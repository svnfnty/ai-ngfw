"""Normalized security event schemas, validation, and data minimization rules."""

from __future__ import annotations

import hashlib
import ipaddress
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

MAX_RAW_LINE_BYTES = 65_536
MAX_TEXT_FIELD_LEN = 512
MAX_PREVIEW_LEN = 256

# Fields that may contain raw packet payloads or sensitive tokens and must not be stored.
STRIPPED_PAYLOAD_KEYS = frozenset({"payload", "payload_printable", "packet", "raw_packet", "authorization", "cookie"})


class EventValidationError(ValueError):
    """Raised when an input record violates schema, size, or field constraints."""


def sanitize_text(value: Any, max_len: int = MAX_TEXT_FIELD_LEN) -> str:
    text = str(value).replace("\x00", "").strip()
    if len(text) > max_len:
        return text[: max_len - 3] + "..."
    return text


def minimize_metadata(raw_meta: dict[str, Any]) -> dict[str, Any]:
    """Strip raw packet payloads and bound string lengths in metadata."""
    cleaned: dict[str, Any] = {}
    for key, val in raw_meta.items():
        if str(key).lower() in STRIPPED_PAYLOAD_KEYS:
            continue
        if isinstance(val, dict):
            cleaned[str(key)] = minimize_metadata(val)
        elif isinstance(val, list):
            cleaned[str(key)] = [
                sanitize_text(item) if isinstance(item, str) else item
                for item in val[:32]
            ]
        elif isinstance(val, str):
            cleaned[str(key)] = sanitize_text(val)
        elif isinstance(val, (int, float, bool)) or val is None:
            cleaned[str(key)] = val
        else:
            cleaned[str(key)] = sanitize_text(val)
    return cleaned


def normalize_timestamp(raw_ts: Any) -> datetime:
    """Parse ISO-8601 strings or Unix epoch numbers into UTC datetimes."""
    if isinstance(raw_ts, (int, float)) and not isinstance(raw_ts, bool):
        return datetime.fromtimestamp(float(raw_ts), tz=timezone.utc)
    if not isinstance(raw_ts, str) or not raw_ts.strip():
        raise EventValidationError("Missing or empty timestamp")

    text = raw_ts.strip()
    # Handle numeric epoch strings from Zeek TSV logs
    try:
        return datetime.fromtimestamp(float(text), tz=timezone.utc)
    except ValueError:
        pass

    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    # Suricata timestamps sometimes omit colon in offset, e.g. +0000
    if len(text) >= 5 and text[-5] in {"+", "-"} and text[-4:].isdigit():
        text = text[:-2] + ":" + text[-2:]
    try:
        dt = datetime.fromisoformat(text)
    except ValueError as exc:
        raise EventValidationError(f"Unparseable timestamp: {raw_ts!r}") from exc
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def normalize_ip(raw_ip: Any, allow_none: bool = True) -> str | None:
    if raw_ip is None or str(raw_ip).strip() in {"", "-"}:
        if allow_none:
            return None
        raise EventValidationError("Missing required IP address")
    try:
        return str(ipaddress.ip_address(str(raw_ip).strip()))
    except ValueError as exc:
        raise EventValidationError(f"Invalid IP address: {raw_ip!r}") from exc


def normalize_port(raw_port: Any) -> int | None:
    if raw_port is None or str(raw_port).strip() in {"", "-"}:
        return None
    if isinstance(raw_port, bool):
        raise EventValidationError(f"Invalid port boolean: {raw_port!r}")
    try:
        port = int(raw_port)
    except (TypeError, ValueError) as exc:
        raise EventValidationError(f"Invalid port: {raw_port!r}") from exc
    if not (0 <= port <= 65535):
        raise EventValidationError(f"Port out of range: {port}")
    return port


def compute_correlation_id(
    src_ip: str | None,
    src_port: int | None,
    dst_ip: str | None,
    dst_port: int | None,
    protocol: str | None,
    occurred_at: datetime,
    fallback_seed: str = "",
) -> str:
    """Compute a deterministic correlation ID linking cross-sensor events on the same flow."""
    if src_ip and dst_ip:
        proto = (protocol or "unknown").lower()
        # ICMP endpoints don't share consistent port semantics across Suricata vs Zeek
        if proto == "icmp":
            a, b = sorted([src_ip, dst_ip])
            bucket = int(occurred_at.timestamp()) // 300
            raw = f"icmp|{a}|{b}|{bucket}"
        else:
            ep1 = f"{src_ip}:{src_port if src_port is not None else '-'}"
            ep2 = f"{dst_ip}:{dst_port if dst_port is not None else '-'}"
            a, b = sorted([ep1, ep2])
            bucket = int(occurred_at.timestamp()) // 300
            raw = f"{proto}|{a}|{b}|{bucket}"
    else:
        raw = f"control|{fallback_seed}|{int(occurred_at.timestamp()) // 300}"
    return "corr_" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]


def compute_event_id(parts: dict[str, Any]) -> str:
    canonical = json.dumps(parts, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return "evt_" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:32]


@dataclass(frozen=True)
class NormalizedEvent:
    event_id: str
    correlation_id: str
    source_sensor: str
    source_file: str
    source_record_id: str | None
    event_type: str
    severity: int
    occurred_at: datetime
    src_ip: str | None
    src_port: int | None
    dst_ip: str | None
    dst_port: int | None
    protocol: str | None
    signature: str | None
    metadata: dict[str, Any] = field(default_factory=dict)
    provenance: dict[str, Any] = field(default_factory=dict)

    def flow_key(self) -> str | None:
        if not (self.src_ip and self.dst_ip):
            return None
        proto = (self.protocol or "unknown").lower()
        if proto == "icmp":
            return f"icmp|{self.src_ip}|{self.dst_ip}"
        return f"{proto}|{self.src_ip}:{self.src_port or 0}->{self.dst_ip}:{self.dst_port or 0}"


@dataclass(frozen=True)
class IngestionFailure:
    source_sensor: str
    source_file: str
    reason: str
    raw_preview: str

    @classmethod
    def from_raw(cls, source_sensor: str, source_file: str, reason: str, raw_line: str) -> "IngestionFailure":
        return cls(
            source_sensor=source_sensor,
            source_file=source_file,
            reason=sanitize_text(reason, 256),
            raw_preview=sanitize_text(raw_line, MAX_PREVIEW_LEN),
        )

