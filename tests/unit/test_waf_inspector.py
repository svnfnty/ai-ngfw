"""Unit tests for the live WAF & Passive Scan HTTP inspector."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
WAF_DIR = REPO_ROOT / "sensors" / "waf-proxy"
if str(WAF_DIR) not in sys.path:
    sys.path.insert(0, str(WAF_DIR))

from inspector import ReconRateTracker, inspect_http_request  # noqa: E402


class WafInspectorTests(unittest.TestCase):
    def test_benign_search_emits_low_severity_http_event(self) -> None:
        res = inspect_http_request(
            method="GET",
            raw_target="/search?q=Suricata",
            user_agent="Mozilla/5.0",
            client_ip="172.28.10.50",
        )
        self.assertFalse(res["blocked"])
        self.assertFalse(res["is_alert"])
        self.assertEqual(res["event"]["source_sensor"], "zeek")
        self.assertEqual(res["event"]["severity"], 1)

    def test_sqli_attack_is_blocked_and_marked_severity_3(self) -> None:
        res = inspect_http_request(
            method="GET",
            raw_target="/search?q=1%20OR%201%3D1%20UNION%20SELECT%201%2C2--",
            user_agent="Mozilla/5.0",
            client_ip="172.28.10.10",
        )
        self.assertTrue(res["blocked"])
        self.assertTrue(res["is_alert"])
        self.assertEqual(res["event"]["severity"], 3)
        self.assertEqual(res["event"]["source_sensor"], "gateway")
        self.assertIn("200002", res["event"]["metadata"]["http"]["matched_rule_ids"])

    def test_passive_scanning_and_404_burst_detection(self) -> None:
        tracker = ReconRateTracker(threshold=3, window_seconds=30.0)

        env_probe = inspect_http_request(
            method="GET",
            raw_target="/.env",
            user_agent="ai-ngfw-scanner/1.0",
            client_ip="172.28.10.99",
            rate_tracker=tracker,
        )
        self.assertFalse(env_probe["blocked"])
        self.assertTrue(env_probe["is_alert"])
        self.assertEqual(env_probe["event"]["source_sensor"], "suricata")
        self.assertEqual(env_probe["event"]["severity"], 2)
        rule_ids = env_probe["event"]["metadata"]["http"]["matched_rule_ids"]
        self.assertIn("200004", rule_ids)
        self.assertIn("200005", rule_ids)

        inspect_http_request(method="GET", raw_target="/random1", client_ip="172.28.10.99", rate_tracker=tracker)
        burst = inspect_http_request(method="GET", raw_target="/random2", client_ip="172.28.10.99", rate_tracker=tracker)
        self.assertTrue(burst["is_alert"])
        self.assertTrue(burst["blocked"])
        self.assertTrue(burst["burst_blocked"])
        self.assertEqual(burst["event"]["severity"], 3)
        self.assertIn("200006", burst["event"]["metadata"]["http"]["matched_rule_ids"])

        followup = inspect_http_request(method="GET", raw_target="/", client_ip="172.28.10.99", rate_tracker=tracker)
        self.assertTrue(followup["blocked"])
        self.assertTrue(followup["burst_blocked"])


if __name__ == "__main__":
    unittest.main()
