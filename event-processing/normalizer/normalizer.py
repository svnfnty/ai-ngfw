"""Normalize Suricata EVE JSON, Zeek (JSON/TSV), and gateway audit records."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Iterator

_SCHEMA_DIR = str(Path(__file__).resolve().parents[1] / "schemas")
if _SCHEMA_DIR not in sys.path:
    sys.path.insert(0, _SCHEMA_DIR)

from event_schema import (  # noqa: E402
    MAX_RAW_LINE_BYTES,
    EventValidationError,
    IngestionFailure,
    NormalizedEvent,
    compute_correlation_id,
    compute_event_id,
    minimize_metadata,
    normalize_ip,
    normalize_port,
    normalize_timestamp,
    sanitize_text,
)


def _check_line_size(raw_line: str) -> None:
    if len(raw_line.encode("utf-8", errors="replace")) > MAX_RAW_LINE_BYTES:
        raise EventValidationError(f"Record exceeds maximum allowed size ({MAX_RAW_LINE_BYTES} bytes)")


def normalize_suricata_record(rec: dict[str, Any], source_file: str) -> NormalizedEvent | None:
    if not isinstance(rec, dict):
        raise EventValidationError("Suricata record must be a JSON object")

    event_type = str(rec.get("event_type", "")).strip().lower()
    if not event_type:
        raise EventValidationError("Suricata record missing event_type")
    if event_type == "stats":
        return None  # Periodic engine stats are operational metrics, not flow/security events

    occurred_at = normalize_timestamp(rec.get("timestamp"))
    src_ip = normalize_ip(rec.get("src_ip"))
    dst_ip = normalize_ip(rec.get("dest_ip"))
    src_port = normalize_port(rec.get("src_port"))
    dst_port = normalize_port(rec.get("dest_port"))
    proto = str(rec.get("proto", "")).strip().lower() or None

    alert_block = rec.get("alert") if isinstance(rec.get("alert"), dict) else {}
    signature = sanitize_text(alert_block.get("signature")) if alert_block.get("signature") else None

    severity = 1
    if event_type == "alert":
        raw_sev = alert_block.get("severity", 2)
        severity = max(1, min(4, int(raw_sev))) if isinstance(raw_sev, int) else 2

    source_record_id = str(rec.get("flow_id")) if rec.get("flow_id") is not None else None
    meta_raw: dict[str, Any] = {}
    for key in ("http", "dns", "tls", "fileinfo", "flow", "icmp_type", "icmp_code", "app_proto"):
        if key in rec:
            meta_raw[key] = rec[key]
    if alert_block:
        meta_raw["alert"] = {
            k: alert_block[k]
            for k in ("signature_id", "category", "severity", "action")
            if k in alert_block
        }

    metadata = minimize_metadata(meta_raw)
    correlation_id = compute_correlation_id(src_ip, src_port, dst_ip, dst_port, proto, occurred_at)
    event_id = compute_event_id({
        "sensor": "suricata",
        "event_type": event_type,
        "ts": occurred_at.isoformat(),
        "src_ip": src_ip,
        "src_port": src_port,
        "dst_ip": dst_ip,
        "dst_port": dst_port,
        "proto": proto,
        "sig": signature,
        "flow_id": source_record_id,
    })

    return NormalizedEvent(
        event_id=event_id,
        correlation_id=correlation_id,
        source_sensor="suricata",
        source_file=source_file,
        source_record_id=source_record_id,
        event_type=event_type,
        severity=severity,
        occurred_at=occurred_at,
        src_ip=src_ip,
        src_port=src_port,
        dst_ip=dst_ip,
        dst_port=dst_port,
        protocol=proto,
        signature=signature,
        metadata=metadata,
        provenance={
            "sensor": "suricata",
            "source_file": source_file,
            "flow_id": source_record_id,
        },
    )


def normalize_zeek_record(rec: dict[str, Any], log_type: str, source_file: str) -> NormalizedEvent | None:
    if not isinstance(rec, dict):
        raise EventValidationError("Zeek record must be an object")
    if log_type in {"packet_filter", "loaded_scripts"}:
        return None

    occurred_at = normalize_timestamp(rec.get("ts"))
    src_ip = normalize_ip(rec.get("id.orig_h"))
    dst_ip = normalize_ip(rec.get("id.resp_h"))
    src_port = normalize_port(rec.get("id.orig_p"))
    dst_port = normalize_port(rec.get("id.resp_p"))
    proto = str(rec.get("proto", "")).strip().lower() or None
    if proto is None and log_type == "http":
        proto = "tcp"

    uid = str(rec.get("uid")) if rec.get("uid") is not None else None
    signature = sanitize_text(rec.get("query") or rec.get("uri") or "") or None

    excluded = {"ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "proto"}
    meta_raw = {k: v for k, v in rec.items() if k not in excluded and v is not None}
    metadata = minimize_metadata(meta_raw)

    correlation_id = compute_correlation_id(
        src_ip, src_port, dst_ip, dst_port, proto, occurred_at, fallback_seed=uid or log_type
    )
    event_id = compute_event_id({
        "sensor": "zeek",
        "log_type": log_type,
        "ts": occurred_at.isoformat(),
        "uid": uid,
        "src_ip": src_ip,
        "src_port": src_port,
        "dst_ip": dst_ip,
        "dst_port": dst_port,
        "proto": proto,
    })

    return NormalizedEvent(
        event_id=event_id,
        correlation_id=correlation_id,
        source_sensor="zeek",
        source_file=source_file,
        source_record_id=uid,
        event_type=f"zeek_{log_type}",
        severity=1,
        occurred_at=occurred_at,
        src_ip=src_ip,
        src_port=src_port,
        dst_ip=dst_ip,
        dst_port=dst_port,
        protocol=proto,
        signature=signature,
        metadata=metadata,
        provenance={
            "sensor": "zeek",
            "log_type": log_type,
            "source_file": source_file,
            "uid": uid,
        },
    )


def normalize_gateway_record(rec: dict[str, Any], source_file: str) -> NormalizedEvent:
    if not isinstance(rec, dict):
        raise EventValidationError("Gateway record must be an object")

    event_name = str(rec.get("event", "")).strip()
    if not event_name:
        raise EventValidationError("Gateway audit record missing 'event'")

    occurred_at = normalize_timestamp(rec.get("timestamp"))
    policy_id = sanitize_text(rec.get("policy_id") or rec.get("restored_policy_id") or "gateway")
    severity = 3 if "failed" in event_name or "rejected" in event_name else 1
    meta = minimize_metadata({k: v for k, v in rec.items() if k not in {"timestamp", "event"}})
    correlation_id = compute_correlation_id(None, None, None, None, None, occurred_at, fallback_seed=policy_id)
    event_id = compute_event_id({
        "sensor": "gateway",
        "event": event_name,
        "ts": occurred_at.isoformat(),
        "policy_id": policy_id,
        "version": rec.get("version"),
    })

    return NormalizedEvent(
        event_id=event_id,
        correlation_id=correlation_id,
        source_sensor="gateway",
        source_file=source_file,
        source_record_id=policy_id,
        event_type=event_name,
        severity=severity,
        occurred_at=occurred_at,
        src_ip=None,
        src_port=None,
        dst_ip=None,
        dst_port=None,
        protocol=None,
        signature=event_name,
        metadata=meta,
        provenance={
            "sensor": "gateway",
            "source_file": source_file,
        },
    )


def iter_suricata_file(path: Path) -> Iterator[NormalizedEvent | IngestionFailure]:
    source_file = path.name
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for raw_line in handle:
            line = raw_line.strip()
            if not line:
                continue
            try:
                _check_line_size(line)
                rec = json.loads(line)
                ev = normalize_suricata_record(rec, source_file=source_file)
                if ev is not None:
                    yield ev
            except (json.JSONDecodeError, EventValidationError, ValueError) as exc:
                yield IngestionFailure.from_raw("suricata", source_file, str(exc), line)


def iter_zeek_file(path: Path) -> Iterator[NormalizedEvent | IngestionFailure]:
    log_type = path.stem
    source_file = path.name
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    first_data = next((ln for ln in lines if ln.strip() and not ln.startswith("#")), "")

    if first_data.lstrip().startswith("{"):
        for raw_line in lines:
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            try:
                _check_line_size(line)
                rec = json.loads(line)
                ev = normalize_zeek_record(rec, log_type=log_type, source_file=source_file)
                if ev is not None:
                    yield ev
            except (json.JSONDecodeError, EventValidationError, ValueError) as exc:
                yield IngestionFailure.from_raw("zeek", source_file, str(exc), line)
        return

    # Zeek TSV mode
    fields: list[str] = []
    separator = "\t"
    unset_field = "-"
    for raw_line in lines:
        line = raw_line.rstrip("\r\n")
        if not line:
            continue
        if line.startswith("#separator "):
            raw_sep = line.split(" ", 1)[1]
            separator = bytes(raw_sep, "utf-8").decode("unicode_escape")
            continue
        if line.startswith("#unset_field"):
            unset_field = line.split(separator, 1)[1] if separator in line else "-"
            continue
        if line.startswith("#fields"):
            fields = line.split(separator)[1:]
            continue
        if line.startswith("#"):
            continue

        try:
            _check_line_size(line)
            if not fields:
                raise EventValidationError("Zeek TSV data encountered before #fields header")
            parts = line.split(separator)
            if len(parts) != len(fields):
                raise EventValidationError(f"Expected {len(fields)} TSV columns, got {len(parts)}")
            rec = {k: (None if v == unset_field else v) for k, v in zip(fields, parts)}
            ev = normalize_zeek_record(rec, log_type=log_type, source_file=source_file)
            if ev is not None:
                yield ev
        except (EventValidationError, ValueError) as exc:
            yield IngestionFailure.from_raw("zeek", source_file, str(exc), line)


def iter_gateway_audit_file(path: Path) -> Iterator[NormalizedEvent | IngestionFailure]:
    source_file = path.name
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for raw_line in handle:
            line = raw_line.strip()
            if not line:
                continue
            try:
                _check_line_size(line)
                rec = json.loads(line)
                yield normalize_gateway_record(rec, source_file=source_file)
            except (json.JSONDecodeError, EventValidationError, ValueError) as exc:
                yield IngestionFailure.from_raw("gateway", source_file, str(exc), line)

