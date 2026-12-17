"""Unit tests for Phase 7 LLM security analyst, redaction, recommendation bridge, and approval."""

from __future__ import annotations

import json
import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parents[2]
for sub in (
    REPO_ROOT / "ai-engine" / "llm-analyst",
    REPO_ROOT / "ai-defense" / "prompt-injection-defense",
    REPO_ROOT / "policy-engine" / "recommendations",
    REPO_ROOT / "policy-engine" / "approval",
):
    if str(sub) not in sys.path:
        sys.path.insert(0, str(sub))

from analyst import investigate_incident  # noqa: E402
from redaction import minimize_incident_events, redact_text  # noqa: E402
from translator import build_candidate_policy_from_report  # noqa: E402
from workflow import ApprovalError, approve_recommendation, reject_recommendation  # noqa: E402


class _StaticLlmClient:
    model_name = "static-test-llm"

    def __init__(self, public_message: str) -> None:
        self.public_message = public_message

    def complete(self, system_prompt: str, user_prompt: str) -> str:
        _ = (system_prompt, user_prompt)
        return json.dumps({
            "incident_id": "inc_sqli_context",
            "summary": "Observed SQL injection indicator.",
            "severity": "high",
            "correlated_event_ids": ["evt_sqli_context"],
            "investigative_steps": ["Review the blocked request."],
            "recommended_mitigations": [],
            "limitations": "Minimized telemetry only.",
            "public_message": self.public_message,
        })


class LlmAnalystUnitTests(unittest.TestCase):
    def test_secret_and_pii_redaction(self) -> None:
        text = "Authorization: Bearer super_secret_token_12345 user=alice@example.com api_key=mysecret999"
        redacted, count = redact_text(text)
        self.assertGreaterEqual(count, 3)
        self.assertNotIn("super_secret_token_12345", redacted)
        self.assertNotIn("alice@example.com", redacted)
        self.assertNotIn("mysecret999", redacted)

        minimized, mcount = minimize_incident_events([
            {
                "event_id": "evt_1",
                "event_type": "alert",
                "severity": 2,
                "metadata": {
                    "authorization": "Bearer abcdefgh1234",
                    "http": {"url": "/login?token=secret12345"},
                },
            }
        ])
        self.assertGreaterEqual(mcount, 2)
        serialized = json.dumps(minimized)
        self.assertNotIn("abcdefgh1234", serialized)
        self.assertNotIn("secret12345", serialized)

    def test_investigate_translate_and_human_approval_gate(self) -> None:
        events = [
            {
                "event_id": "evt_http_001",
                "correlation_id": "corr_1",
                "source_sensor": "suricata",
                "event_type": "alert",
                "severity": 3,
                "occurred_at": "2026-12-16T04:00:00+00:00",
                "src_ip": "172.28.10.10",
                "src_port": 44100,
                "dst_ip": "172.28.20.10",
                "dst_port": 80,
                "protocol": "tcp",
                "signature": "AI-NGFW LAB Suspicious User-Agent Simulation",
            }
        ]
        report = investigate_incident("inc_001", events)
        self.assertEqual(report.incident_id, "inc_001")
        self.assertEqual(report.severity, "high")
        self.assertIn("evt_http_001", report.correlated_event_ids)
        self.assertEqual(len(report.recommended_mitigations), 1)

        rec = build_candidate_policy_from_report(report.to_dict())
        self.assertEqual(rec["status"], "pending_approval")
        self.assertIn("counter drop", rec["compiled_preview"])

        # AI cannot approve its own recommendation
        with self.assertRaises(ApprovalError):
            approve_recommendation(rec, "llm-analyst")

        approved = approve_recommendation(rec, "secops-lead", note="Verified probe")
        self.assertEqual(approved["status"], "approved")
        self.assertEqual(approved["approved_by"], "secops-lead")

        # Cannot reject an already-approved recommendation
        with self.assertRaises(ApprovalError):
            reject_recommendation(approved, "secops-lead", "too late")

    def test_remote_llm_failure_falls_back_to_local_analyst(self) -> None:
        events = [
            {
                "event_id": "evt_http_fallback",
                "correlation_id": "corr_fallback",
                "source_sensor": "suricata",
                "event_type": "alert",
                "severity": 3,
                "occurred_at": "2026-12-16T04:00:00+00:00",
                "src_ip": "172.28.10.10",
                "dst_ip": "172.28.20.10",
                "dst_port": 80,
                "protocol": "tcp",
                "signature": "AI-NGFW LAB Fallback Probe",
            }
        ]
        env = {
            "LLM_API_KEY": "test-key",
            "LLM_ENDPOINT": "https://llm.invalid/v1/chat/completions",
            "LLM_MODEL": "test-model",
        }
        with patch.dict(os.environ, env, clear=False):
            with patch(
                "analyst.OpenAICompatibleLlmClient.complete",
                side_effect=RuntimeError("429 Too Many Requests"),
            ):
                report = investigate_incident("inc_fallback", events)
        self.assertEqual(report.model_name, "deterministic-local-analyst-0.6")
        self.assertTrue(report.public_message)
        self.assertIn("evt_http_fallback", report.correlated_event_ids)

    def _sqli_events(self) -> list[dict]:
        return [
            {
                "event_id": "evt_sqli_context",
                "correlation_id": "corr_sqli_context",
                "source_sensor": "suricata",
                "event_type": "alert",
                "severity": 3,
                "occurred_at": "2026-12-16T04:00:00+00:00",
                "src_ip": "172.28.10.10",
                "dst_ip": "172.28.20.10",
                "dst_port": 80,
                "protocol": "tcp",
                "signature": "AI-NGFW WAF SQL Injection Indicator",
                "metadata": {"http": {"matched_rule_ids": ["200002"]}},
            }
        ]

    def test_public_message_reflects_detected_attack_category(self) -> None:
        report = investigate_incident("inc_sqli_context", self._sqli_events())
        self.assertIn("SQL injection", report.public_message or "")
        self.assertIn("threat", report.public_message or "")
        self.assertIn("recorded for security review", report.public_message or "")

        xss_events = [dict(self._sqli_events()[0], metadata={"http": {"matched_rule_ids": ["200003"]}})]
        xss_report = investigate_incident("inc_sqli_context", xss_events)
        self.assertIn("cross-site scripting", (xss_report.public_message or "").lower())
        self.assertIn("recorded for security review", xss_report.public_message or "")

    def test_llm_public_message_used_when_safe_and_relevant(self) -> None:
        llm_copy = (
            "SQL injection attempt blocked; input probing threatens the database "
            "and was recorded for security review. Stop."
        )
        report = investigate_incident(
            "inc_sqli_context",
            self._sqli_events(),
            client=_StaticLlmClient(llm_copy),
        )
        self.assertEqual(report.model_name, "static-test-llm")
        self.assertEqual(report.public_message, llm_copy)

    def test_irrelevant_or_unsafe_llm_public_message_falls_back_to_context(self) -> None:
        generic = investigate_incident(
            "inc_sqli_context",
            self._sqli_events(),
            client=_StaticLlmClient("This request was denied. Stop probing this host."),
        )
        self.assertIn("SQL injection", generic.public_message or "")

        missing_threat_context = investigate_incident(
            "inc_sqli_context",
            self._sqli_events(),
            client=_StaticLlmClient("Your SQL injection attempt was blocked. Stop probing this input."),
        )
        self.assertIn("recorded for security review", missing_threat_context.public_message or "")

        unsafe = investigate_incident(
            "inc_sqli_context",
            self._sqli_events(),
            client=_StaticLlmClient("SQL injection blocked; visit http://example.invalid for details."),
        )
        self.assertIn("SQL injection", unsafe.public_message or "")
        self.assertNotIn("http", unsafe.public_message or "")


if __name__ == "__main__":
    unittest.main()

