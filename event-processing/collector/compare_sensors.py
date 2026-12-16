"""Compare Suricata EVE JSON and Zeek logs for Milestone v0.1.0.

Handles both Zeek JSON logs (LogAscii::use_json = T) and standard Zeek TSV logs,
and skips malformed lines with a warning count rather than crashing.
"""

from __future__ import annotations

import argparse
import json
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class SensorSummary:
    total_records: int = 0
    malformed_lines: int = 0
    event_types: Counter[str] = field(default_factory=Counter)
    alerts: list[str] = field(default_factory=list)
    flows: set[tuple[str, int | None, str, int | None, str]] = field(default_factory=set)


def _normalize_proto(val: Any) -> str:
    return str(val).lower() if val is not None else "unknown"


def parse_suricata_eve(eve_path: Path) -> SensorSummary:
    summary = SensorSummary()
    if not eve_path.exists():
        return summary

    with eve_path.open("r", encoding="utf-8", errors="replace") as handle:
        for raw_line in handle:
            line = raw_line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                summary.malformed_lines += 1
                continue
            if not isinstance(rec, dict):
                summary.malformed_lines += 1
                continue

            summary.total_records += 1
            ev_type = str(rec.get("event_type", "unknown"))
            summary.event_types[ev_type] += 1

            src_ip = rec.get("src_ip")
            dst_ip = rec.get("dest_ip")
            if src_ip and dst_ip:
                summary.flows.add((
                    str(src_ip),
                    rec.get("src_port"),
                    str(dst_ip),
                    rec.get("dest_port"),
                    _normalize_proto(rec.get("proto")),
                ))

            if ev_type == "alert":
                sig = (rec.get("alert") or {}).get("signature", "<unnamed>")
                summary.alerts.append(str(sig))
    return summary


def _parse_zeek_tsv(lines: list[str], log_name: str, summary: SensorSummary) -> None:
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
        if not fields:
            summary.malformed_lines += 1
            continue

        parts = line.split(separator)
        if len(parts) != len(fields):
            summary.malformed_lines += 1
            continue

        rec = {
            k: (None if v == unset_field else v)
            for k, v in zip(fields, parts)
        }
        _record_zeek_dict(rec, log_name, summary)


def _record_zeek_dict(rec: dict[str, Any], log_name: str, summary: SensorSummary) -> None:
    summary.total_records += 1
    summary.event_types[log_name] += 1
    src_ip = rec.get("id.orig_h")
    dst_ip = rec.get("id.resp_h")
    if src_ip and dst_ip:
        src_port = int(rec["id.orig_p"]) if rec.get("id.orig_p") is not None else None
        dst_port = int(rec["id.resp_p"]) if rec.get("id.resp_p") is not None else None
        summary.flows.add((
            str(src_ip),
            src_port,
            str(dst_ip),
            dst_port,
            _normalize_proto(rec.get("proto")),
        ))


def parse_zeek_dir(zeek_dir: Path) -> SensorSummary:
    summary = SensorSummary()
    if not zeek_dir.exists():
        return summary

    for log_file in sorted(zeek_dir.glob("*.log")):
        log_name = log_file.stem
        lines = log_file.read_text(encoding="utf-8", errors="replace").splitlines()
        first_data = next((ln for ln in lines if ln.strip() and not ln.startswith("#")), "")
        if first_data.lstrip().startswith("{"):
            for raw_line in lines:
                line = raw_line.strip()
                if not line or line.startswith("#"):
                    continue
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError:
                    summary.malformed_lines += 1
                    continue
                if isinstance(rec, dict):
                    _record_zeek_dict(rec, log_name, summary)
                else:
                    summary.malformed_lines += 1
        else:
            _parse_zeek_tsv(lines, log_name, summary)
    return summary


def build_report(suricata_eve: Path, zeek_dir: Path) -> dict[str, Any]:
    suri = parse_suricata_eve(suricata_eve)
    zeek = parse_zeek_dir(zeek_dir)
    shared_flows = suri.flows & zeek.flows
    return {
        "suricata": {
            "total_records": suri.total_records,
            "malformed_lines": suri.malformed_lines,
            "event_types": dict(suri.event_types),
            "unique_flows": len(suri.flows),
            "alerts": suri.alerts,
        },
        "zeek": {
            "total_records": zeek.total_records,
            "malformed_lines": zeek.malformed_lines,
            "log_types": dict(zeek.event_types),
            "unique_flows": len(zeek.flows),
        },
        "comparison": {
            "shared_5tuples": len(shared_flows),
            "suricata_only_5tuples": len(suri.flows - zeek.flows),
            "zeek_only_5tuples": len(zeek.flows - suri.flows),
        },
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Compare Suricata EVE JSON and Zeek logs.")
    parser.add_argument(
        "--suricata-eve",
        type=Path,
        default=Path("sensors/capture/output/suricata/eve.json"),
        help="Path to Suricata eve.json",
    )
    parser.add_argument(
        "--zeek-dir",
        type=Path,
        default=Path("sensors/capture/output/zeek"),
        help="Directory containing Zeek .log files",
    )
    args = parser.parse_args()
    report = build_report(args.suricata_eve, args.zeek_dir)
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()

