"""Unit tests for Phase 10 DNS, TLS, IOC enrichment, API monitor, and Graduated Risk Response."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
for sub in (
    REPO_ROOT / "ai-engine" / "threat-intelligence",
    REPO_ROOT / "ai-defense" / "api-abuse-detection",
    REPO_ROOT / "policy-engine" / "recommendations",
):
    if str(sub) not in sys.path:
        sys.path.insert(0, str(sub))

from api_monitor import evaluate_api_request  # noqa: E402
from dns_tls_analyzer import analyze_dns_behavior, analyze_tls_metadata  # noqa: E402
from ioc_enrichment import enrich_event_with_iocs  # noqa: E402
from risk_response import evaluate_graduated_response  # noqa: E402


class Phase10ProtectionTests(unittest.TestCase):
    def test_dns_and_tls_behavior_analyzers(self) -> None:
        benign_dns = analyze_dns_behavior("api.example.com")
        self.assertFalse(benign_dns["suspicious"])

        tunnel_dns = analyze_dns_behavior(
            "a9f8d7c6b5e4f3a29182736455aabbccddeeff11223344.c2.malicious.zip",
            nxdomain_ratio=0.8,
            query_rate_per_min=45.0,
        )
        self.assertTrue(tunnel_dns["suspicious"])
        self.assertIn("high_subdomain_entropy", tunnel_dns["findings"])
        self.assertIn("excessive_qname_length", tunnel_dns["findings"])
        self.assertIn("high_nxdomain_burst", tunnel_dns["findings"])

        tls_ok = analyze_tls_metadata({"version": "TLSv1.3", "sni": "app.ai-ngfw.lab"})
        self.assertFalse(tls_ok["suspicious"])

        tls_bad = analyze_tls_metadata({"version": "TLSv1.0", "self_signed": True, "expired": True})
        self.assertTrue(tls_bad["suspicious"])
        self.assertIn("deprecated_tls_version:TLSv1.0", tls_bad["findings"])
        self.assertIn("self_signed_certificate", tls_bad["findings"])

    def test_ioc_enrichment_and_api_behavior_monitor(self) -> None:
        matches = enrich_event_with_iocs({
            "src_ip": "198.51.100.77",
            "metadata": {"dns": {"rrname": "sub.c2.malicious.lab"}, "http": {"http_user_agent": "ai-ngfw-scanner/0.1"}},
        })
        self.assertEqual(len(matches), 3)

        routes = {"/api/v1/policies": {"GET", "POST"}}
        self.assertFalse(evaluate_api_request("GET", "/api/v1/policies", routes)["blocked"])
        self.assertTrue(evaluate_api_request("DELETE", "/api/v1/policies", routes)["blocked"])
        self.assertTrue(evaluate_api_request("GET", "/api/v1/policies?q=../../etc/passwd", routes)["blocked"])

    def test_graduated_risk_response_levels(self) -> None:
        self.assertEqual(evaluate_graduated_response(["evt_0"]).level, 0)
        l1 = evaluate_graduated_response(["evt_1"], ml_anomaly_score=0.72)
        self.assertEqual(l1.level, 1)
        self.assertFalse(l1.requires_human_approval)

        l2 = evaluate_graduated_response(["evt_2"], ioc_match=True)
        self.assertEqual(l2.level, 2)

        l3 = evaluate_graduated_response(["evt_3"], signature_match=True, ml_anomaly_score=0.85)
        self.assertEqual(l3.level, 3)
        self.assertTrue(l3.requires_human_approval)

        l4 = evaluate_graduated_response(["evt_4"], signature_match=True, ai_compromise_suspected=True)
        self.assertEqual(l4.level, 4)


if __name__ == "__main__":
    unittest.main()

