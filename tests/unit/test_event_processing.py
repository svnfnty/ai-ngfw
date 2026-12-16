"""Unit tests for Phase 5 event normalization, correlation, deduplication, and resilience."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

EP_ROOT = Path(__file__).resolve().parents[2] / "event-processing"
for sub in ("schemas", "normalizer", "correlation", "collector"):
    p = str(EP_ROOT / sub)
    if p not in sys.path:
        sys.path.insert(0, p)

from ingest import collect_and_store  # noqa: E402
from store import InMemoryTelemetryStore  # noqa: E402


class EventProcessingTests(unittest.TestCase):
    def test_suricata_zeek_correlation_minimization_and_dedup(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            eve = root / "eve.json"
            http_ev = {
                "timestamp": "2026-12-16T03:00:00.000000+0000",
                "flow_id": 9001,
                "event_type": "alert",
                "src_ip": "10.20.0.10",
                "src_port": 44100,
                "dest_ip": "10.30.0.20",
                "dest_port": 80,
                "proto": "TCP",
                "payload": "U0VDUkVUX1BBWUxPQUQ=",
                "payload_printable": "Authorization: Bearer secret-token",
                "alert": {"signature": "AI-NGFW LAB Test HTTP Probe", "severity": 2},
                "http": {"url": "/health", "http_user_agent": "ai-ngfw-scanner/0.1"},
            }
            # Duplicate line in same file + stats line (ignored)
            eve.write_text(
                "\n".join([
                    json.dumps(http_ev),
                    json.dumps(http_ev),
                    json.dumps({"timestamp": "2026-12-16T03:00:01+0000", "event_type": "stats"}),
                ]),
                encoding="utf-8",
            )

            zeek_dir = root / "zeek"
            zeek_dir.mkdir()
            (zeek_dir / "conn.log").write_text(
                json.dumps({
                    "ts": 1797390000.0,
                    "uid": "Czeek123",
                    "id.orig_h": "10.20.0.10",
                    "id.orig_p": 44100,
                    "id.resp_h": "10.30.0.20",
                    "id.resp_p": 80,
                    "proto": "tcp",
                }) + "\n",
                encoding="utf-8",
            )

            audit = root / "audit.jsonl"
            audit.write_text(
                json.dumps({
                    "timestamp": "2026-12-16T03:00:02+00:00",
                    "event": "deploy_succeeded",
                    "policy_id": "lab-baseline",
                    "version": "0.3.1",
                }) + "\n",
                encoding="utf-8",
            )

            store = InMemoryTelemetryStore()
            res1 = collect_and_store(store, suricata_eve=eve, zeek_dir=zeek_dir, gateway_audit=audit)
            self.assertEqual(res1["in_batch_duplicates_dropped"], 1)
            self.assertEqual(res1["inserted_events"], 3)
            self.assertEqual(res1["malformed_or_oversized"], 0)

            # Verify payload fields stripped (data minimization)
            suri_rows = store.query_events(source_sensor="suricata")
            zeek_rows = store.query_events(source_sensor="zeek")
            self.assertEqual(len(suri_rows), 1)
            self.assertEqual(len(zeek_rows), 1)
            self.assertEqual(suri_rows[0]["correlation_id"], zeek_rows[0]["correlation_id"])
            stored_suri = store.events[suri_rows[0]["event_id"]]
            self.assertNotIn("payload", stored_suri.metadata)
            self.assertNotIn("payload_printable", stored_suri.metadata)
            self.assertEqual(stored_suri.provenance["source_file"], "eve.json")

            # Re-ingest same files -> store deduplicates completely
            res2 = collect_and_store(store, suricata_eve=eve, zeek_dir=zeek_dir, gateway_audit=audit)
            self.assertEqual(res2["inserted_events"], 0)
            self.assertEqual(res2["duplicate_events"], 3)

    def test_malformed_oversized_and_retention(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            eve = root / "eve.json"
            oversized = json.dumps({
                "timestamp": "2026-12-16T03:00:00+0000",
                "event_type": "http",
                "blob": "A" * 70_000,
            })
            bad_ip = json.dumps({
                "timestamp": "2026-12-16T03:00:00+0000",
                "event_type": "flow",
                "src_ip": "not-an-ip",
                "dest_ip": "10.30.0.20",
                "proto": "TCP",
            })
            old_valid = json.dumps({
                "timestamp": "2020-01-01T00:00:00+0000",
                "event_type": "flow",
                "src_ip": "10.20.0.10",
                "src_port": 1234,
                "dest_ip": "10.30.0.20",
                "dest_port": 80,
                "proto": "TCP",
            })
            eve.write_text("\n".join(["{bad-json", oversized, bad_ip, old_valid]), encoding="utf-8")

            zeek_dir = root / "zeek"
            zeek_dir.mkdir()
            (zeek_dir / "dns.log").write_text(
                "\n".join([
                    "#separator \\x09",
                    "#unset_field\t-",
                    "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tquery",
                    "1797390000.0\tCdns1\t10.20.0.10\t53531\t10.30.0.53\t53\tudp\ttest.ai-ngfw.lab",
                    "bad\tcolumn\tcount",
                ]),
                encoding="utf-8",
            )

            store = InMemoryTelemetryStore()
            res = collect_and_store(store, suricata_eve=eve, zeek_dir=zeek_dir)
            self.assertEqual(res["inserted_events"], 2)
            self.assertEqual(res["malformed_or_oversized"], 4)
            self.assertEqual(len(store.failures), 4)

            # Purge records older than 30 days relative to 2026-12-16
            purged = store.purge_older_than(30, now=datetime(2026, 12, 16, tzinfo=timezone.utc))
            self.assertEqual(purged["purged_events"], 1)
            self.assertEqual(store.stats()["events"], 1)


if __name__ == "__main__":
    unittest.main()

