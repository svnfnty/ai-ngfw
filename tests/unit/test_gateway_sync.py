"""Unit tests for Phase 9 GatewaySyncAgent: signed sync, tamper rejection, outage resilience, event flush."""

from __future__ import annotations

import sys
import tempfile
import unittest
import urllib.error
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
for sub in (
    REPO_ROOT / "gateway" / "agent",
    REPO_ROOT / "policy-engine" / "rollback",
    REPO_ROOT / "policy-engine" / "signing",
):
    if str(sub) not in sys.path:
        sys.path.insert(0, str(sub))

from deployer import CommandResult, PolicyDeployer  # noqa: E402
from integrity import sign_policy_bundle  # noqa: E402
from sync_agent import GatewaySyncAgent, SyncConfig  # noqa: E402


class GatewaySyncTests(unittest.TestCase):
    def test_sync_tamper_rejection_outage_and_recovery(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fallback = root / "baseline.nft"
            fallback.write_text("#!/usr/sbin/nft -f\nflush ruleset\n", encoding="utf-8")
            state_dir = root / "state"
            hmac_key = b"phase9-sync-key"

            deployer = PolicyDeployer(
                state_dir=state_dir,
                fallback_nft=fallback,
                runner=lambda _args: CommandResult(0, "", ""),
            )

            valid_policy = {
                "policy_id": "cloud-pol",
                "version": "0.9.0",
                "default_forward_policy": "drop",
                "rules": [
                    {
                        "rule_id": "allow-http",
                        "action": "accept",
                        "direction": "forward",
                        "protocol": "tcp",
                        "src_cidr": "10.50.10.0/24",
                        "dst_cidr": "10.50.20.0/24",
                        "dst_port": 80,
                    }
                ],
            }
            signed_bundle = sign_policy_bundle(valid_policy, hmac_key)

            mode = {"state": "valid", "ingested": []}

            def fake_transport(method: str, url: str, headers: dict, body: dict | None):
                _ = headers
                if mode["state"] == "outage":
                    raise urllib.error.URLError("Control plane unreachable")
                if method == "GET" and url.endswith("/policies/latest"):
                    if mode["state"] == "tampered":
                        tampered = {
                            "policy": {**valid_policy, "version": "0.9.9"},
                            "integrity": signed_bundle["integrity"],
                        }
                        return 200, tampered
                    return 200, signed_bundle
                if method == "POST" and "/heartbeat" in url:
                    return 200, {"status": "ok"}
                if method == "POST" and "/events/ingest" in url:
                    mode["ingested"].extend((body or {}).get("events", []))
                    return 201, {"inserted": len((body or {}).get("events", []))}
                return 404, {}

            cfg = SyncConfig(
                control_plane_url="http://control-plane.local",
                node_id=1,
                gateway_token="gw-tok",
                hmac_key=hmac_key,
                state_dir=state_dir,
                fallback_nft=fallback,
            )
            agent = GatewaySyncAgent(cfg, deployer=deployer, transport=fake_transport)

            # 1. Valid sync updates gateway to v0.9.0
            r1 = agent.sync_once()
            self.assertEqual(r1["status"], "synced")
            self.assertEqual(r1["enforced_policy_version"], "0.9.0")
            self.assertEqual(r1["policy_action"], "updated:0.9.0")

            # 2. Tampered bundle is rejected; v0.9.0 remains active
            mode["state"] = "tampered"
            r2 = agent.sync_once()
            self.assertEqual(r2["status"], "synced")
            self.assertEqual(r2["enforced_policy_version"], "0.9.0")
            self.assertTrue(r2["policy_action"].startswith("rejected:"))

            # 3. Control-plane outage keeps v0.9.0 active & queues events
            mode["state"] = "outage"
            agent.queue_events([{"event_id": "evt_buffered_1"}])
            r3 = agent.sync_once()
            self.assertEqual(r3["status"], "offline_resilient")
            self.assertEqual(r3["enforced_policy_version"], "0.9.0")
            self.assertEqual(r3["outage_cycles"], 1)

            # 4. Recovery flushes buffered events
            mode["state"] = "valid"
            r4 = agent.sync_once()
            self.assertEqual(r4["status"], "synced")
            self.assertEqual(r4["flushed_events"], 1)
            self.assertEqual(len(mode["ingested"]), 1)


if __name__ == "__main__":
    unittest.main()

