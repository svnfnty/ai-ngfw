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
        self.assertTrue(env_probe["blocked"])
        self.assertTrue(env_probe["is_alert"])
        self.assertEqual(env_probe["event"]["source_sensor"], "gateway")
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

    def test_unknown_path_tracking_can_be_disabled_for_api_proxy(self) -> None:
        tracker = ReconRateTracker(threshold=1, window_seconds=30.0)
        verdict = inspect_http_request(
            method="GET",
            raw_target="/api/v1/events?page=1",
            client_ip="172.18.0.1",
            rate_tracker=tracker,
            track_unknown_paths=False,
        )
        self.assertTrue(verdict["is_unknown_path"])
        self.assertFalse(verdict["is_alert"])
        self.assertFalse(verdict["blocked"])

    def test_expanded_attack_payloads_are_blocked(self) -> None:
        cases = [
            ("/search?q=;cat%20/etc/passwd", "200010"),
            ("/search?q=%7B%7B7*7%7D%7D", "200011"),
            ("/search?q=%3Ciframe%20src%3Dhttps%3A%2F%2Fexample.com%3E", "200003"),
            ("/search?q=%3Cimg%20src%3Dx%20onpointerover%3Dalert(1)%3E", "200003"),
            ("/search?url=http://169.254.169.254/latest/meta-data/", "200012"),
            ("/search?q=%24%7Bjndi%3Aldap%3A%2F%2Fx%2Fa%7D", "200014"),
            ("/api/v1/login?username%5B%24ne%5D=admin", "200016"),
            ("/login?next=//evil.example", "200017"),
            ("/search?q=O%3A8%3A%22stdClass%22%3A0%3A%7B%7D", "200018"),
            ("/graphql?query=%7B__schema%7Btypes%7Bname%7D%7D%7D", "200019"),
            ("/search?q=foo%0d%0aSet-Cookie%3A%20evil%3D1", "200015"),
        ]
        for target, expected_rule in cases:
            with self.subTest(target=target):
                res = inspect_http_request(
                    method="GET",
                    raw_target=target,
                    user_agent="Mozilla/5.0",
                    client_ip="172.28.10.20",
                )
                self.assertTrue(res["blocked"])
                self.assertTrue(res["is_alert"])
                self.assertIn(expected_rule, res["event"]["metadata"]["http"]["matched_rule_ids"])

    def test_xxe_payload_in_body_is_blocked(self) -> None:
        res = inspect_http_request(
            method="POST",
            raw_target="/api/v1/import",
            user_agent="Mozilla/5.0",
            client_ip="172.28.10.21",
            body_text='<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><foo>&xxe;</foo>',
        )
        self.assertTrue(res["blocked"])
        self.assertIn("200013", res["event"]["metadata"]["http"]["matched_rule_ids"])

    def test_benign_api_request_is_not_blocked(self) -> None:
        res = inspect_http_request(
            method="GET",
            raw_target="/api/v1/events?page=1&per_page=20",
            user_agent="Mozilla/5.0",
            client_ip="172.28.10.22",
        )
        self.assertFalse(res["blocked"])
        self.assertFalse(res["is_alert"])

    def test_rate_tracker_escalates_repeated_blocks(self) -> None:
        tracker = ReconRateTracker(
            threshold=1,
            window_seconds=1.0,
            block_seconds=10.0,
            escalate_factor=2.0,
            max_block_seconds=25.0,
        )
        self.assertEqual(tracker.record_unknown_path("10.0.0.1", now=0.0), 1)
        self.assertEqual(tracker.remaining_block_seconds("10.0.0.1", now=0.0), 10)
        self.assertFalse(tracker.is_blocked("10.0.0.1", now=10.5))

        self.assertEqual(tracker.record_unknown_path("10.0.0.1", now=10.5), 1)
        self.assertEqual(tracker.remaining_block_seconds("10.0.0.1", now=10.5), 20)
        self.assertFalse(tracker.is_blocked("10.0.0.1", now=31.0))

        self.assertEqual(tracker.record_unknown_path("10.0.0.1", now=31.0), 1)
        self.assertEqual(tracker.remaining_block_seconds("10.0.0.1", now=31.0), 25)


if __name__ == "__main__":
    unittest.main()
