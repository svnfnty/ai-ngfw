"""Phase 5 Python event collector CLI: ingest, query, and retention management."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

_ROOT = Path(__file__).resolve().parents[1]
for _sub in ("schemas", "normalizer", "correlation", "collector"):
    _p = str(_ROOT / _sub)
    if _p not in sys.path:
        sys.path.insert(0, _p)

from correlator import EventCorrelator  # noqa: E402
from event_schema import IngestionFailure, NormalizedEvent  # noqa: E402
from normalizer import iter_gateway_audit_file, iter_suricata_file, iter_zeek_file  # noqa: E402
from store import InMemoryTelemetryStore, PostgresTelemetryStore, TelemetryStore  # noqa: E402


def collect_and_store(
    store: TelemetryStore,
    suricata_eve: Path | None = None,
    zeek_dir: Path | None = None,
    gateway_audit: Path | None = None,
) -> dict[str, Any]:
    events: list[NormalizedEvent] = []
    failures: list[IngestionFailure] = []

    if suricata_eve and suricata_eve.exists():
        for item in iter_suricata_file(suricata_eve):
            if isinstance(item, IngestionFailure):
                failures.append(item)
            else:
                events.append(item)

    if zeek_dir and zeek_dir.exists():
        for log_file in sorted(zeek_dir.glob("*.log")):
            for item in iter_zeek_file(log_file):
                if isinstance(item, IngestionFailure):
                    failures.append(item)
                else:
                    events.append(item)

    if gateway_audit and gateway_audit.exists():
        for item in iter_gateway_audit_file(gateway_audit):
            if isinstance(item, IngestionFailure):
                failures.append(item)
            else:
                events.append(item)

    correlator = EventCorrelator()
    unique_events = correlator.process(events)
    write_summary = store.write_batch(unique_events, list(correlator.flows.values()), failures)
    return {
        "parsed_events": len(events),
        "in_batch_duplicates_dropped": correlator.duplicates_dropped,
        "correlated_flows": len(correlator.flows),
        "malformed_or_oversized": len(failures),
        **write_summary,
    }


def _build_store(dsn: str | None) -> TelemetryStore:
    if not dsn or dsn == "memory":
        return InMemoryTelemetryStore()
    return PostgresTelemetryStore(dsn)


def main() -> int:
    parser = argparse.ArgumentParser(description="AI-NGFW Event Collector & Telemetry CLI")
    parser.add_argument(
        "--dsn",
        default=os.environ.get("AI_NGFW_DB_DSN", "memory"),
        help="PostgreSQL DSN (or 'memory' for dry-run)",
    )
    parser.add_argument(
        "--schema",
        type=Path,
        default=Path(__file__).resolve().parents[2] / "database" / "schemas" / "001_phase5_telemetry.sql",
    )

    sub = parser.add_subparsers(dest="command", required=True)
    ing = sub.add_parser("ingest", help="Ingest Suricata, Zeek, and gateway logs")
    ing.add_argument("--suricata-eve", type=Path, default=None)
    ing.add_argument("--zeek-dir", type=Path, default=None)
    ing.add_argument("--gateway-audit", type=Path, default=None)

    qry = sub.add_parser("query", help="Query stored security events")
    qry.add_argument("--sensor", default=None)
    qry.add_argument("--event-type", default=None)
    qry.add_argument("--correlation-id", default=None)
    qry.add_argument("--limit", type=int, default=20)

    prg = sub.add_parser("purge", help="Purge records older than retention days")
    prg.add_argument("--days", type=int, default=30)

    sub.add_parser("stats", help="Print table counts")

    args = parser.parse_args()
    store = _build_store(args.dsn)
    if args.schema.exists():
        store.ensure_schema(args.schema)

    if args.command == "ingest":
        res = collect_and_store(
            store,
            suricata_eve=args.suricata_eve,
            zeek_dir=args.zeek_dir,
            gateway_audit=args.gateway_audit,
        )
        print(json.dumps(res, indent=2))
        return 0

    if args.command == "query":
        rows = store.query_events(
            source_sensor=args.sensor,
            event_type=args.event_type,
            correlation_id=args.correlation_id,
            limit=args.limit,
        )
        print(json.dumps(rows, indent=2))
        return 0

    if args.command == "purge":
        print(json.dumps(store.purge_older_than(args.days), indent=2))
        return 0

    print(json.dumps(store.stats(), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

