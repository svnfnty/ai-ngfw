"""Tests for safe logging of best-effort gateway telemetry failures."""

from __future__ import annotations

import sys
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parents[2]
for directory in (
    REPO_ROOT / "sensors" / "api-waf",
    REPO_ROOT / "sensors" / "waf-proxy",
    REPO_ROOT / "ai-defense",
):
    if str(directory) not in sys.path:
        sys.path.insert(0, str(directory))

import app as api_waf  # noqa: E402


class ApiWafTelemetryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.original_control_plane_url = api_waf.CONTROL_PLANE_URL
        self.original_gateway_token = api_waf.GATEWAY_TOKEN
        api_waf.CONTROL_PLANE_URL = "http://control-plane.test"
        api_waf.GATEWAY_TOKEN = "test-secret-token"
        with api_waf._telemetry_failure_log_lock:
            api_waf._telemetry_failure_log_state.clear()

    def tearDown(self) -> None:
        api_waf.CONTROL_PLANE_URL = self.original_control_plane_url
        api_waf.GATEWAY_TOKEN = self.original_gateway_token

    def test_http_rejection_is_logged_without_credentials_or_payload(self) -> None:
        error = urllib.error.HTTPError(
            "http://control-plane.test/api/v1/gateway/events/ingest",
            401,
            "Unauthorized",
            {},
            None,
        )
        payload = {"events": [{"signature": "sensitive-request-detail"}]}

        with patch.object(api_waf.urllib.request, "urlopen", side_effect=error):
            with self.assertLogs(api_waf.LOGGER, level="WARNING") as captured:
                api_waf._post_gateway_json("/api/v1/gateway/events/ingest", payload)

        log_output = "\n".join(captured.output)
        self.assertIn("http_status_401", log_output)
        self.assertNotIn("test-secret-token", log_output)
        self.assertNotIn("sensitive-request-detail", log_output)


if __name__ == "__main__":
    unittest.main()
