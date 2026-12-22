"""Live HTTP WAF & Passive Scan Inspector aligned with AI-NGFW Coraza/Suricata rules."""

from __future__ import annotations

import hashlib
import html
import math
import re
import time
import unicodedata
import urllib.parse
import uuid
from collections import OrderedDict, defaultdict, deque
from datetime import datetime, timezone
from typing import Any

# Known legitimate paths of the protected demo web application.
KNOWN_APP_PATHS = frozenset({"/", "/search", "/login", "/health", "/favicon.ico"})

# Active exploitation rules aligned with sensors/coraza/rules/ai-ngfw-waf.conf.
# Coverage targets common autonomous-scanner/pentest payloads (sqlmap, nuclei,
# dalfox, command injection, SSTI, XXE, SSRF, NoSQLi, etc.) while keeping the
# patterns specific enough for normal API traffic.
ACTIVE_THREAT_RULES: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    (
        "200002",
        "AI-NGFW WAF SQL Injection Indicator",
        re.compile(
            r"(?i)(?:union\s+(?:all\s+)?select|select\s+.+\s+from|\bor\s+1\s*=\s*1\b|\band\s+1\s*=\s*1\b|'\s*or\s*'?1'?\s*=\s*'?1|;\s*(?:drop|delete|insert|update)\s+|(?:sleep|benchmark|pg_sleep)\s*\(|waitfor\s+delay|information_schema|\bload_file\s*\(|\binto\s+outfile\b|\bxp_cmdshell\b)"
        ),
    ),
    (
        "200003",
        "AI-NGFW WAF XSS Indicator",
        re.compile(
            r"(?i)(?:<script\b|javascript:|on(?:error|load|mouseover|focus|click|submit)\s*=|<svg\b[^>]*\bon\w+\s*=|<iframe\b[^>]*\bsrc\s*=|<img\b[^>]*\bon\w+\s*=|\bsrcdoc\s*=|data:text/html)"
        ),
    ),
    (
        "200001",
        "AI-NGFW WAF Path Traversal Attempt",
        re.compile(r"(?i)(?:\.\./|\.\.\\|/etc/passwd|/etc/shadow|%2e%2e(?:%2f|/|%5c))"),
    ),
    (
        "200010",
        "AI-NGFW WAF Command Injection Indicator",
        re.compile(
            r"(?i)(?:[;&|]\s*(?:cat|ls|id|whoami|uname|pwd|curl|wget|nc|ncat|bash|sh|python[0-9.]*|perl|php|powershell(?:\.exe)?|cmd(?:\.exe)?)\b|\$\((?:cat|ls|id|whoami|uname|curl|wget|nc|bash|sh)\b|`(?:cat|ls|id|whoami|uname|curl|wget|nc|bash|sh)\b|\b(?:/bin/(?:ba)?sh|cmd\.exe|powershell(?:\.exe)?)\s+(?:-c|-Command)\b)"
        ),
    ),
    (
        "200011",
        "AI-NGFW WAF Server-Side Template Injection Indicator",
        re.compile(
            r"(?i)(?:\{\{\s*(?:7\s*\*\s*7|config\b|self\b|request\b|[\w.\[\]()]*__(?:class|mro|subclasses|globals|builtins)__)|<%=\s*[\w.()+\-*/ ]|#\{\s*(?:7\s*\*\s*7|[\w.]*__class__)|\$\{\s*(?:7\s*\*\s*7|(?:env|sys|java|script):))"
        ),
    ),
    (
        "200012",
        "AI-NGFW WAF SSRF Indicator",
        re.compile(
            r"(?i)(?:https?://(?:169\.254\.169\.254|\[?fd00:ec2::254\]?|metadata\.google\.internal|metadata\.azure\.internal)\b|\b(?:gopher|dict|file)://)"
        ),
    ),
    (
        "200013",
        "AI-NGFW WAF XXE Indicator",
        re.compile(
            r"(?i)(?:<!DOCTYPE[^>]{0,200}\b(?:ENTITY|SYSTEM|PUBLIC)\b|<!ENTITY\s+%?\s*[\w.-]+\s+(?:SYSTEM|PUBLIC)\b)"
        ),
    ),
    (
        "200014",
        "AI-NGFW WAF Log4Shell JNDI Injection Indicator",
        re.compile(r"(?i)\$\{\s*jndi\s*[:/]"),
    ),
    (
        "200016",
        "AI-NGFW WAF NoSQL Injection Indicator",
        re.compile(
            r"(?i)(?:[\"']?\$(?:ne|gt|gte|lt|lte|in|nin|regex|where|exists|type|or|and|not|expr|mod|all|elemMatch|size)\b[\"']?\s*(?::|\]|=)|\$(?:where|function)\s*[:(])"
        ),
    ),
    (
        "200017",
        "AI-NGFW WAF Open Redirect Indicator",
        re.compile(
            r"(?i)(?:[?&](?:next|url|redirect|redirect_uri|redirect_url|return|returnUrl|return_to|continue|dest|destination|target|r)\s*=\s*(?:https?:)?//)"
        ),
    ),
    (
        "200018",
        "AI-NGFW WAF Insecure Deserialization Indicator",
        re.compile(
            r"(?i)(?:\bO:\d+:\"[^\"]+\"|rO0AB|aced0005|java\.lang\.(?:Runtime|ProcessBuilder)|<java\s+version=|!!(?:javax|java)\.|__VIEWSTATE|type\s*:\s*['\"]?java\.lang\.)"
        ),
    ),
    (
        "200019",
        "AI-NGFW WAF GraphQL Introspection Indicator",
        re.compile(r"(?i)(?:\b__schema\b|\b__type\s*\(|\bintrospectionQuery\b)"),
    ),
)

# CRLF / HTTP header injection is checked against decoded (pre-normalized) text
# because normalization replaces control characters with spaces.
HEADER_INJECTION_RE = re.compile(
    r"(?i)(?:\r|\n)\s*(?:(?:set-cookie|location|content-length|content-type|host|x-forwarded-for|transfer-encoding|connection)\s*:|http/\d\.\d\s+\d{3}\b)"
)

# Passive recon / scanner user agents aligned with sensors/suricata/rules/local.rules
SCANNER_UA_RE = re.compile(
    r"(?i)\b(ai-ngfw-scanner|sqlmap|nikto|gobuster|ffuf|feroxbuster|dirsearch|wfuzz|dirb|nmap|masscan|nuclei|httpx|katana|dalfox|wpscan|dirbuster|zaproxy|acunetix|burp|whatweb|amass|subfinder|assetfinder|headlesschrome|phantomjs|selenium|webdriver)\b"
)

# Passive reconnaissance sensitive paths commonly probed by automated scanners
SENSITIVE_RECON_PATHS: tuple[str, ...] = (
    "/.env",
    "/.env.",
    "/.git",
    "/.svn",
    "/.hg",
    "/.DS_Store",
    "/.aws/credentials",
    "/.docker/config.json",
    "/wp-admin",
    "/wp-login.php",
    "/wp-content",
    "/wp-includes",
    "/phpmyadmin",
    "/phpinfo.php",
    "/info.php",
    "/actuator",
    "/server-status",
    "/backup.sql",
    "/backup.zip",
    "/backup.tar.gz",
    "/db.sql",
    "/dump.sql",
    "/config.php",
    "/config.json",
    "/docker-compose.yml",
    "/Dockerfile",
    "/xmlrpc.php",
    "/admin",
    "/metrics",
    "/debug",
    "/console",
    "/cgi-bin",
    "/manager/html",
    "/jenkins",
    "/solr",
    "/_profiler",
    "/vendor/phpunit",
)

API_DOCUMENTATION_PATHS: tuple[str, ...] = (
    "/docs",
    "/redoc",
    "/openapi.json",
    "/openapi.yaml",
    "/openapi.yml",
    "/swagger.json",
    "/swagger-ui",
    "/api-docs",
    "/graphiql",
)

SECRET_KEY_RE = re.compile(r"(?i)(password|passwd|secret|token|authorization|api_key)")
SECRET_VALUE_RE = re.compile(
    r"(?i)((?:password|passwd|secret|token|authorization|api[_-]?key)\s*[=:]\s*)(?:\"[^\"]*\"|'[^']*'|[^&\s,;}]+)"
)
SQL_COMMENT_RE = re.compile(r"/\*.*?\*/|--[^\r\n]*|\#[^\r\n]*", re.DOTALL)


def _decode_layers(value: str, passes: int = 4) -> str:
    """Decode common nested URL/HTML encodings before applying signatures."""
    decoded = value
    for _ in range(passes):
        next_value = html.unescape(urllib.parse.unquote_plus(decoded))
        # JSON unicode escapes and escaped slashes are common in API payloads.
        next_value = re.sub(
            r"\\u([0-9a-fA-F]{4})",
            lambda match: chr(int(match.group(1), 16)),
            next_value,
        ).replace(r"\/", "/")
        if next_value == decoded:
            break
        decoded = next_value
    return decoded


def _normalize_attack_text(value: str) -> tuple[str, str]:
    """Return comment-preserving and comment-joining forms for signature checks."""
    decoded = unicodedata.normalize("NFKC", _decode_layers(value))
    # SQL comments can separate tokens or split a keyword (e.g. UN/**/ION).
    # Check both interpretations while forwarding the untouched request upstream.
    variants = (SQL_COMMENT_RE.sub(" ", decoded), SQL_COMMENT_RE.sub("", decoded))
    normalized = []
    for variant in variants:
        variant = "".join(" " if ord(char) < 32 else char for char in variant)
        normalized.append(re.sub(r"\s+", " ", variant).strip())
    return normalized[0], normalized[1]


class ReconRateTracker:
    """Sliding window tracker and temporary blocklist for directory / 404 burst scans."""

    def __init__(
        self,
        threshold: int = 4,
        window_seconds: float = 30.0,
        block_seconds: float = 60.0,
        max_sources: int = 8192,
        *,
        escalate_factor: float = 1.0,
        max_block_seconds: float | None = None,
    ) -> None:
        self.threshold = threshold
        self.window_seconds = window_seconds
        self.block_seconds = block_seconds
        self.max_sources = max(128, max_sources)
        self.escalate_factor = max(1.0, float(escalate_factor))
        self.max_block_seconds = max(block_seconds, float(max_block_seconds or block_seconds))
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._blocked_until: dict[str, float] = {}
        self._strikes: dict[str, int] = {}
        self._last_strike: dict[str, float] = {}
        self._last_seen: OrderedDict[str, float] = OrderedDict()

    def _touch(self, src_ip: str, ts: float) -> None:
        self._last_seen[src_ip] = ts
        self._last_seen.move_to_end(src_ip)
        while len(self._last_seen) > self.max_sources:
            expired_ip, _ = self._last_seen.popitem(last=False)
            self._hits.pop(expired_ip, None)
            self._blocked_until.pop(expired_ip, None)
            self._strikes.pop(expired_ip, None)
            self._last_strike.pop(expired_ip, None)

    def is_blocked(self, src_ip: str, now: float | None = None) -> bool:
        ts = time.monotonic() if now is None else now
        until = self._blocked_until.get(src_ip, 0.0)
        if until > ts:
            self._touch(src_ip, ts)
            return True
        if src_ip in self._blocked_until:
            del self._blocked_until[src_ip]
        return False

    def remaining_block_seconds(self, src_ip: str, now: float | None = None) -> int:
        ts = time.monotonic() if now is None else now
        remaining = self._blocked_until.get(src_ip, 0.0) - ts
        return max(0, int(math.ceil(remaining)))

    def record_unknown_path(self, src_ip: str, now: float | None = None) -> int:
        ts = time.monotonic() if now is None else now
        self._touch(src_ip, ts)
        bucket = self._hits[src_ip]
        bucket.append(ts)
        cutoff = ts - self.window_seconds
        while bucket and bucket[0] < cutoff:
            bucket.popleft()
        count = len(bucket)
        if count >= self.threshold:
            # Repeated lockouts within the same tracker lifetime escalate the
            # cooldown duration up to max_block_seconds.
            strikes = self._strikes.get(src_ip, 0) + 1
            self._strikes[src_ip] = strikes
            self._last_strike[src_ip] = ts
            duration = min(
                self.max_block_seconds,
                self.block_seconds * (self.escalate_factor ** (strikes - 1)),
            )
            self._blocked_until[src_ip] = ts + duration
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
    cleaned = _decode_layers(text).replace("\x00", "").strip()
    if SECRET_KEY_RE.search(cleaned):
        cleaned = SECRET_VALUE_RE.sub(r"\1[REDACTED]", cleaned)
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
    decoded_target = _decode_layers(raw_target)
    path_only = decoded_target.split("?", 1)[0] or "/"
    normalized_payloads = _normalize_attack_text(f"{raw_target} {body_text}")

    matched_rules: list[dict[str, Any]] = []

    for rule_id, sig_name, pattern in ACTIVE_THREAT_RULES:
        if any(pattern.search(payload) for payload in normalized_payloads):
            matched_rules.append({"rule_id": rule_id, "signature": sig_name, "severity": 3, "category": "active_threat"})

    # Check CRLF/header injection before normalization strips control characters.
    if HEADER_INJECTION_RE.search(_decode_layers(f"{raw_target}\n{body_text}")):
        matched_rules.append({
            "rule_id": "200015",
            "signature": "AI-NGFW WAF HTTP Header Injection Indicator",
            "severity": 3,
            "category": "active_threat",
        })

    if user_agent and SCANNER_UA_RE.search(user_agent):
        matched_rules.append({
            "rule_id": "200004",
            "signature": "AI-NGFW WAF Scanner User-Agent Detected",
            "severity": 2,
            "category": "passive_scan",
        })

    lower_path = path_only.lower()
    if any(lower_path == p or lower_path.startswith(f"{p}/") for p in API_DOCUMENTATION_PATHS):
        matched_rules.append({
            "rule_id": "200007",
            "signature": "AI-NGFW API Documentation Endpoint Blocked",
            "severity": 2,
            "category": "policy_block",
        })

    if any(lower_path == p or lower_path.startswith(f"{p}/") for p in SENSITIVE_RECON_PATHS):
        matched_rules.append({
            "rule_id": "200005",
            "signature": f"AI-NGFW Passive Recon Sensitive Path Probe ({path_only[:64]})",
            "severity": 2,
            "category": "passive_scan",
        })

    is_known_path = lower_path in KNOWN_APP_PATHS
    is_unknown_path = not is_known_path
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

    # Explicit scanner identities are actionable. Payload rules remain the primary
    # defense because a scanner can trivially change its User-Agent.
    has_blocking_threat = any(
        r["category"] in {"active_threat", "burst_block", "policy_block"} or r["rule_id"] == "200004"
        for r in matched_rules
    )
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
