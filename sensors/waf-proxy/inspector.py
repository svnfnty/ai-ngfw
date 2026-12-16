"""Live HTTP WAF & Passive Scan Inspector aligned with AI-NGFW Coraza/Suricata rules."""

from __future__ import annotations

import hashlib
import re
import time
import urllib.parse
import uuid
from collections import defaultdict, deque
from datetime import datetime, timezone
from typing import Any

# Known legitimate paths of the protected demo web application.
KNOWN_APP_PATHS = frozenset({"/", "/search", "/login", "/health", "/favicon.ico"})

# Active exploitation rules aligned with sensors/coraza/rules/ai-ngfw-waf.conf
ACTIVE_THREAT_RULES: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    (
        "200002",
        "AI-NGFW WAF SQL Injection Indicator",
        re.compile(
            r"(?i)(?:union\s+(?:all\s+)?select|select\s+.+\s+from|\bor\s+1=1\b|'\s*or\s*'?1'?\s*=\s*'?1|;\s*(?:drop|delete|insert|update)\s+|(?:sleep|benchmark)\s*\(|waitfor\s+delay|information_schema)"
        ),
    ),
    (
        "200003",
        "AI-NGFW WAF XSS Indicator",
        re.compile(r"(?i)(?:<script\b|javascript:|on(?:error|load|mouseover)\s*=)"),
    ),
    (
        "200001",
        "AI-NGFW WAF Path Traversal Attempt",
        re.compile(r"(?i)(?:\.\./|\.\.\\|/etc/passwd|/etc/shadow)"),
    ),
)

# Passive recon / scanner user agents aligned with sensors/suricata/rules/local.rules
SCANNER_UA_RE = re.compile(
    r"(?i)\b(ai-ngfw-scanner|sqlmap|nikto|gobuster|ffuf|nmap|masscan|nuclei|wpscan|dirbuster|zaproxy|acunetix|burp)\b"
)

# Passive reconnaissance sensitive paths commonly probed by automated scanners
SENSITIVE_RECON_PATHS: tuple[str, ...] = (
    "/.env",
    "/.git",
    "/wp-admin",
    "/wp-login.php",
    "/phpmyadmin",
    "/actuator",
    "/server-status",
    "/backup.sql",
    "/config.php",
    "/xmlrpc.php",
    "/admin",
)

SECRET_KEY_RE = re.compile(r"(?i)(password|passwd|secret|token|authorization|api_key)")


class ReconRateTracker:
    """Sliding window tracker and temporary blocklist for directory / 404 burst scans."""

    def __init__(self, threshold: int = 4, window_seconds: float = 30.0, block_seconds: float = 60.0) -> None:
        self.threshold = threshold
        self.window_seconds = window_seconds
        self.block_seconds = block_seconds
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._blocked_until: dict[str, float] = {}

    def is_blocked(self, src_ip: str, now: float | None = None) -> bool:
        ts = time.monotonic() if now is None else now
        until = self._blocked_until.get(src_ip, 0.0)
        if until > ts:
            return True
        if src_ip in self._blocked_until:
            del self._blocked_until[src_ip]
        return False

    def record_unknown_path(self, src_ip: str, now: float | None = None) -> int:
        ts = time.monotonic() if now is None else now
        bucket = self._hits[src_ip]
        bucket.append(ts)
        cutoff = ts - self.window_seconds
        while bucket and bucket[0] < cutoff:
            bucket.popleft()
        count = len(bucket)
        if count >= self.threshold:
            self._blocked_until[src_ip] = ts + self.block_seconds
        return count


class LiveFlowTracker:
    """Per-source sliding-window request counter feeding live ML flow features."""

    def __init__(self, window_seconds: float = 60.0) -> None:
        self.window_seconds = window_seconds
        self._events: dict[str, deque[tuple[float, bool]]] = defaultdict(deque)

    def record(self, src_ip: str, failed: bool, now: float | None = None) -> tuple[int, float]:
        """Record one request and return (requests_in_window, failed_ratio_in_window)."""
        ts = time.monotonic() if now is None else now
        bucket = self._events[src_ip]
        bucket.append((ts, failed))
        cutoff = ts - self.window_seconds
        while bucket and bucket[0][0] < cutoff:
            bucket.popleft()
        total = len(bucket)
        failures = sum(1 for _, was_failed in bucket if was_failed)
        return total, (failures / total if total else 0.0)


def _redact_preview(text: str, max_len: int = 240) -> str:
    cleaned = text.replace("\x00", "").strip()
    if SECRET_KEY_RE.search(cleaned):
        cleaned = re.sub(r"(?i)(password|passwd|secret|token|api_key)\s*=\s*[^&\s]+", r"\1=[REDACTED]", cleaned)
    return cleaned[: max_len - 3] + "..." if len(cleaned) > max_len else cleaned


def inspect_http_request(
    *,
    method: str,
    raw_target: str,
    user_agent: str = "",
    client_ip: str = "172.28.10.10",
    body_text: str = "",
    dst_ip: str = "172.28.20.10",
    dst_port: int = 80,
    rate_tracker: ReconRateTracker | None = None,
    track_unknown_paths: bool = True,
) -> dict[str, Any]:
    """Inspect an HTTP request for active attacks or passive scanning and return verdict + normalized event."""
    norm_method = method.strip().upper()
    decoded_target = urllib.parse.unquote_plus(raw_target)
    path_only = decoded_target.split("?", 1)[0] or "/"
    combined_payload = f"{decoded_target} {urllib.parse.unquote_plus(body_text)}".strip()

    matched_rules: list[dict[str, Any]] = []

    for rule_id, sig_name, pattern in ACTIVE_THREAT_RULES:
        if pattern.search(combined_payload):
            matched_rules.append({"rule_id": rule_id, "signature": sig_name, "severity": 3, "category": "active_threat"})

    if user_agent and SCANNER_UA_RE.search(user_agent):
        matched_rules.append({
            "rule_id": "200004",
            "signature": "AI-NGFW WAF Scanner User-Agent Detected",
            "severity": 2,
            "category": "passive_scan",
        })

    lower_path = path_only.lower()
    if any(lower_path == p or lower_path.startswith(f"{p}/") for p in SENSITIVE_RECON_PATHS):
        matched_rules.append({
            "rule_id": "200005",
            "signature": f"AI-NGFW Passive Recon Sensitive Path Probe ({path_only[:64]})",
            "severity": 2,
            "category": "passive_scan",
        })

    is_unknown_path = lower_path not in KNOWN_APP_PATHS
    burst_count = 0
    burst_blocked = False
    if track_unknown_paths and rate_tracker is not None and rate_tracker.is_blocked(client_ip):
        burst_blocked = True
        matched_rules.append({
            "rule_id": "200006",
            "signature": "AI-NGFW Burst Scan Cooldown Block Active",
            "severity": 3,
            "category": "burst_block",
        })
    elif track_unknown_paths and is_unknown_path and rate_tracker is not None:
        burst_count = rate_tracker.record_unknown_path(client_ip)
        if burst_count >= rate_tracker.threshold:
            burst_blocked = True
            matched_rules.append({
                "rule_id": "200006",
                "signature": "AI-NGFW Directory Enumeration / Burst Scan Blocked",
                "severity": 3,
                "category": "burst_block",
            })

    has_blocking_threat = any(r["category"] in {"active_threat", "burst_block"} for r in matched_rules)
    has_alert = len(matched_rules) > 0
    max_severity = max((int(r["severity"]) for r in matched_rules), default=1)
    primary_sig = matched_rules[0]["signature"] if matched_rules else f"HTTP {norm_method} {path_only[:64]}"

    now_dt = datetime.now(timezone.utc)
    corr_seed = f"{client_ip}:{dst_ip}:{now_dt.strftime('%Y%m%d%H%M')}"
    correlation_id = "corr_" + hashlib.sha256(corr_seed.encode("utf-8")).hexdigest()[:12]
    event_id = f"evt_waf_{uuid.uuid4().hex[:14]}"

    event_payload = {
        "event_id": event_id,
        "correlation_id": correlation_id,
        "source_sensor": "gateway" if has_blocking_threat else ("suricata" if has_alert else "zeek"),
        "event_type": "alert" if has_alert else "http",
        "severity": max_severity,
        "occurred_at": now_dt.isoformat(),
        "src_ip": client_ip,
        "dst_ip": dst_ip,
        "dst_port": dst_port,
        "protocol": "tcp",
        "signature": primary_sig,
        "metadata": {
            "http": {
                "method": norm_method,
                "url": _redact_preview(raw_target),
                "user_agent": _redact_preview(user_agent, 140),
                "matched_rule_ids": [r["rule_id"] for r in matched_rules],
                "unknown_path_burst_count": burst_count,
            }
        },
        "provenance": {
            "sensor": "ai-ngfw-waf-sensor",
            "mode": "inline_http_inspection",
        },
    }

    return {
        "matched_rules": matched_rules,
        "blocked": has_blocking_threat,
        "burst_blocked": burst_blocked,
        "is_alert": has_alert,
        "is_unknown_path": is_unknown_path,
        "event": event_payload,
    }
