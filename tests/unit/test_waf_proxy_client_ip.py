"""Unit tests for trusted-proxy client IP handling in sensors/waf-proxy."""

from __future__ import annotations

import importlib.util
import sys
import types
import unittest
from pathlib import Path
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parents[2]
WAF_DIR = REPO_ROOT / "sensors" / "waf-proxy"
if str(WAF_DIR) not in sys.path:
    sys.path.insert(0, str(WAF_DIR))


def _load_waf_proxy_app():
    spec = importlib.util.spec_from_file_location("waf_proxy_app_for_ip_tests", WAF_DIR / "app.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _request(peer_host: str | None, forwarded_for: str | None = None):
    headers = {}
    if forwarded_for is not None:
        headers["x-forwarded-for"] = forwarded_for
    client = types.SimpleNamespace(host=peer_host) if peer_host is not None else None
    return types.SimpleNamespace(client=client, headers=headers)


class WafProxyClientIpTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.waf_proxy = _load_waf_proxy_app()

    def setUp(self) -> None:
        self._trusted_patch = patch.object(self.waf_proxy, "TRUSTED_PROXY_HOSTS", frozenset())
        self._trusted_patch.start()

    def tearDown(self) -> None:
        self._trusted_patch.stop()

    def test_xff_is_ignored_from_untrusted_peer(self) -> None:
        req = _request("203.0.113.9", "172.28.10.50, 10.0.0.1")
        self.assertEqual(self.waf_proxy._normalize_client_ip(req), "203.0.113.9")

    def test_xff_is_honored_from_trusted_proxy(self) -> None:
        with patch.object(self.waf_proxy, "TRUSTED_PROXY_HOSTS", frozenset({"172.28.20.2"})):
            req = _request("172.28.20.2", "198.51.100.7, 10.0.0.1")
            self.assertEqual(self.waf_proxy._normalize_client_ip(req), "198.51.100.7")

    def test_invalid_forwarded_value_falls_back_to_peer(self) -> None:
        with patch.object(self.waf_proxy, "TRUSTED_PROXY_HOSTS", frozenset({"172.28.20.2"})):
            req = _request("172.28.20.2", "not-an-ip")
            self.assertEqual(self.waf_proxy._normalize_client_ip(req), "172.28.20.2")

    def test_missing_client_and_invalid_forwarded_value_uses_default(self) -> None:
        req = _request(None, "spoofed")
        self.assertEqual(self.waf_proxy._normalize_client_ip(req), "172.28.10.10")

    def test_peer_ip_is_normalized_when_valid(self) -> None:
        req = _request("2001:db8::1")
        self.assertEqual(self.waf_proxy._normalize_client_ip(req), "2001:db8::1")


if __name__ == "__main__":
    unittest.main()
