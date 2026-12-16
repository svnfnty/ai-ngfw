"""AIDRE Secret Redaction & Input Minimization before LLM incident analysis."""

from __future__ import annotations

import re
from typing import Any

MAX_EVENTS_PER_INCIDENT = 25
MAX_FIELD_CHARS = 320

_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("bearer_token", re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}")),
    ("openai_or_api_key", re.compile(r"\b(?:sk|rk|pk)-[A-Za-z0-9_-]{12,}\b")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{16,}\b")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("basic_auth", re.compile(r"(?i)\bBasic\s+[A-Za-z0-9+/=]{8,}")),
    ("kv_secret", re.compile(r"(?i)\b(password|passwd|secret|api[_-]?key|token)\s*[:=]\s*[^\s,;\"']{4,}")),
    ("email_pii", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
)

_SENSITIVE_KEY_NAMES = frozenset({
    "authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "password",
    "secret",
    "token",
    "api_key",
    "payload",
    "payload_printable",
    "raw_packet",
})


def redact_text(raw: str, max_len: int = MAX_FIELD_CHARS) -> tuple[str, int]:
    """Redact credentials/PII and bound string length. Returns (redacted, redaction_count)."""
    text = raw.replace("\x00", "").strip()
    count = 0
    for label, pattern in _SECRET_PATTERNS:
        text, n = pattern.subn(f"[REDACTED:{label}]", text)
        count += n
    if len(text) > max_len:
        text = text[: max_len - 3] + "..."
    return text, count


def minimize_and_redact_value(value: Any, key_name: str = "") -> tuple[Any, int]:
    if key_name.lower() in _SENSITIVE_KEY_NAMES:
        return "[REDACTED:sensitive_field]", 1
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        total = 0
        for k, v in list(value.items())[:24]:
            cleaned, n = minimize_and_redact_value(v, key_name=str(k))
            out[str(k)] = cleaned
            total += n
        return out, total
    if isinstance(value, list):
        items: list[Any] = []
        total = 0
        for item in value[:16]:
            cleaned, n = minimize_and_redact_value(item)
            items.append(cleaned)
            total += n
        return items, total
    if isinstance(value, str):
        return redact_text(value)
    return value, 0


def minimize_incident_events(events: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], int]:
    """Bound event count and redact secrets/PII from normalized telemetry records."""
    bounded = events[:MAX_EVENTS_PER_INCIDENT]
    minimized: list[dict[str, Any]] = []
    redaction_count = 0

    allowed_fields = (
        "event_id",
        "correlation_id",
        "source_sensor",
        "event_type",
        "severity",
        "occurred_at",
        "src_ip",
        "src_port",
        "dst_ip",
        "dst_port",
        "protocol",
        "signature",
        "metadata",
    )

    for ev in bounded:
        clean_ev: dict[str, Any] = {}
        for field_name in allowed_fields:
            if field_name not in ev:
                continue
            val, n = minimize_and_redact_value(ev[field_name], key_name=field_name)
            clean_ev[field_name] = val
            redaction_count += n
        minimized.append(clean_ev)

    return minimized, redaction_count

