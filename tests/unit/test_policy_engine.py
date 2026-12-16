"""Unit tests for Phase 4 policy validation, signing, nftables compilation, and rollback."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

POLICY_ENGINE = Path(__file__).resolve().parents[2] / "policy-engine"
for sub in ("validation", "signing", "rollback"):
    sub_path = str(POLICY_ENGINE / sub)
    if sub_path not in sys.path:
        sys.path.insert(0, sub_path)

from deployer import CommandResult, DeploymentError, PolicyDeployer  # noqa: E402
from integrity import PolicyIntegrityError, sign_policy_bundle, verify_policy_bundle  # noqa: E402
from policy_schema import PolicyDocument, PolicyValidationError, compile_nftables  # noqa: E402


def _sample_policy(extra_rules: list[dict] | None = None) -> dict:
    rules = [
        {
            "rule_id": "allow-http",
            "action": "accept",
            "direction": "forward",
            "protocol": "tcp",
            "src_cidr": "172.28.10.0/24",
            "dst_cidr": "172.28.20.0/24",
            "dst_port": 80,
            "comment": "Allow web",
        },
        {
            "rule_id": "rate-icmp",
            "action": "accept",
            "direction": "forward",
            "protocol": "icmp",
            "src_cidr": "172.28.10.0/24",
            "dst_cidr": "172.28.20.0/24",
            "rate_limit": "5/second",
        },
    ]
    if extra_rules:
        rules.extend(extra_rules)
    return {
        "policy_id": "test-pol",
        "version": "0.3.1",
        "default_forward_policy": "drop",
        "rules": rules,
    }


class PolicySchemaTests(unittest.TestCase):
    def test_valid_compilation_and_expiration_pruning(self) -> None:
        raw = _sample_policy([
            {
                "rule_id": "temp-ssh",
                "action": "accept",
                "direction": "forward",
                "protocol": "tcp",
                "src_cidr": "172.28.10.10/32",
                "dst_cidr": "172.28.20.10/32",
                "dst_port": 22,
                "expires_at": "2026-01-01T00:00:00Z",
            }
        ])
        doc = PolicyDocument.from_dict(raw)
        script, skipped = compile_nftables(doc, now=datetime(2026, 12, 16, tzinfo=timezone.utc))
        self.assertEqual(skipped, ["temp-ssh"])
        self.assertIn("tcp dport 80 counter accept", script)
        self.assertIn("icmp type echo-request limit rate 5/second counter accept", script)
        self.assertNotIn("tcp dport 22", script)

    def test_rejects_invalid_cidr_port_icmp_and_injection(self) -> None:
        bad_cases = [
            {"src_cidr": "999.999.0.0/24"},
            {"dst_port": 70000},
            {"protocol": "icmp", "dst_port": 80},
            {"comment": 'bad"; exec rm -rf /'},
            {"rule_id": "bad;id"},
            {"rate_limit": "5/eternity"},
        ]
        for patch in bad_cases:
            rule = {
                "rule_id": "r1",
                "action": "accept",
                "direction": "forward",
                "protocol": "tcp",
                "src_cidr": "172.28.10.0/24",
                "dst_cidr": "172.28.20.0/24",
                "dst_port": 80,
            }
            rule.update(patch)
            with self.assertRaises(PolicyValidationError):
                PolicyDocument.from_dict({"policy_id": "p1", "version": "1.0.0", "rules": [rule]})

    def test_rejects_conflicting_rules(self) -> None:
        raw = _sample_policy([
            {
                "rule_id": "deny-http",
                "action": "drop",
                "direction": "forward",
                "protocol": "tcp",
                "src_cidr": "172.28.10.0/24",
                "dst_cidr": "172.28.20.0/24",
                "dst_port": 80,
            }
        ])
        with self.assertRaises(PolicyValidationError):
            PolicyDocument.from_dict(raw)


class PolicySigningAndRollbackTests(unittest.TestCase):
    def test_hmac_signing_and_tamper_rejection(self) -> None:
        key = b"lab-signing-secret"
        bundle = sign_policy_bundle(_sample_policy(), key, signer="pytest")
        verified = verify_policy_bundle(bundle, key)
        self.assertEqual(verified["policy_id"], "test-pol")

        bundle["policy"]["rules"][0]["action"] = "drop"
        with self.assertRaises(PolicyIntegrityError):
            verify_policy_bundle(bundle, key)

    def test_staged_deploy_auto_rollback_and_manual_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fallback = root / "baseline.nft"
            fallback.write_text("#!/usr/sbin/nft -f\nflush ruleset\n", encoding="utf-8")
            state_dir = root / "state"

            calls: list[list[str]] = []
            fail_on_apply_pattern = {"match": ""}

            def fake_runner(args: list[str]) -> CommandResult:
                calls.append(args)
                if args[0] == "-f" and fail_on_apply_pattern["match"] and fail_on_apply_pattern["match"] in args[1]:
                    return CommandResult(returncode=1, stdout="", stderr="simulated kernel apply failure")
                return CommandResult(returncode=0, stdout="", stderr="")

            deployer = PolicyDeployer(state_dir=state_dir, fallback_nft=fallback, runner=fake_runner)
            key = b"test-hmac-key"

            # 1. Valid signed deploy v0.3.1
            b1 = sign_policy_bundle(_sample_policy(), key)
            res1 = deployer.deploy_policy(b1, signing_key=key)
            self.assertEqual(res1["status"], "applied")
            self.assertEqual(res1["version"], "0.3.1")

            # 2. Simulated apply failure on v0.3.2 triggers auto-rollback to known_good (v0.3.1)
            pol2 = _sample_policy()
            pol2["version"] = "0.3.2"
            b2 = sign_policy_bundle(pol2, key)
            fail_on_apply_pattern["match"] = "test-pol-0.3.2.nft"
            with self.assertRaises(DeploymentError):
                deployer.deploy_policy(b2, signing_key=key)
            fail_on_apply_pattern["match"] = ""

            # Verify active state stayed on 0.3.1 and audit logged auto rollback
            state = json.loads((state_dir / "state.json").read_text(encoding="utf-8"))
            self.assertEqual(state["active"]["version"], "0.3.1")
            audit_lines = (state_dir / "audit.jsonl").read_text(encoding="utf-8").splitlines()
            self.assertTrue(any("deploy_failed_auto_rolled_back" in ln for ln in audit_lines))

            # 3. Successful v0.3.3 deploy followed by explicit rollback to v0.3.1
            pol3 = _sample_policy()
            pol3["version"] = "0.3.3"
            b3 = sign_policy_bundle(pol3, key)
            deployer.deploy_policy(b3, signing_key=key)
            rb = deployer.rollback()
            self.assertEqual(rb["status"], "rolled_back")
            self.assertEqual(rb["active"]["version"], "0.3.1")


if __name__ == "__main__":
    unittest.main()

