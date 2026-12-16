"""Generate a reproducible, labeled synthetic flow dataset and approved manifest for Phase 6.

Simulates benign web/DNS/ICMP flows alongside port-scan, brute-force, DNS-tunneling,
and volumetric flood patterns so baseline ML training and evaluation are fully reproducible
without redistributing third-party PCAP/CSV datasets in Git.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import random
from pathlib import Path

COLUMNS = [
    "flow_id",
    "timestamp",
    "duration_sec",
    "src_packets",
    "dst_packets",
    "src_bytes",
    "dst_bytes",
    "protocol",
    "dst_port",
    "conn_freq_window",
    "failed_conn_ratio",
    "dns_query_count",
    "dns_avg_qname_len",
    "label",
]


def generate_rows(total_rows: int = 1200, seed: int = 20261216) -> list[dict[str, object]]:
    rng = random.Random(seed)
    rows: list[dict[str, object]] = []
    base_ts = 1797390000.0

    for idx in range(total_rows):
        ts = round(base_ts + idx * rng.uniform(0.5, 3.0), 3)
        flow_id = f"flow_{10000 + idx}"
        is_attack = rng.random() < 0.22

        if not is_attack:
            profile = rng.choice(["http", "https", "dns", "icmp"])
            if profile in {"http", "https"}:
                port = 80 if profile == "http" else 443
                sp = rng.randint(4, 24)
                dp = rng.randint(4, 28)
                row = {
                    "duration_sec": round(rng.uniform(0.05, 4.5), 3),
                    "src_packets": sp,
                    "dst_packets": dp,
                    "src_bytes": sp * rng.randint(64, 220),
                    "dst_bytes": dp * rng.randint(120, 900),
                    "protocol": "tcp",
                    "dst_port": port,
                    "conn_freq_window": rng.randint(1, 8),
                    "failed_conn_ratio": round(rng.uniform(0.0, 0.08), 3),
                    "dns_query_count": 0,
                    "dns_avg_qname_len": 0.0,
                }
            elif profile == "dns":
                qcnt = rng.randint(1, 3)
                row = {
                    "duration_sec": round(rng.uniform(0.01, 0.25), 3),
                    "src_packets": qcnt,
                    "dst_packets": qcnt,
                    "src_bytes": qcnt * rng.randint(48, 85),
                    "dst_bytes": qcnt * rng.randint(80, 220),
                    "protocol": "udp",
                    "dst_port": 53,
                    "conn_freq_window": rng.randint(1, 10),
                    "failed_conn_ratio": round(rng.uniform(0.0, 0.05), 3),
                    "dns_query_count": qcnt,
                    "dns_avg_qname_len": round(rng.uniform(10.0, 26.0), 2),
                }
            else:
                row = {
                    "duration_sec": round(rng.uniform(0.01, 0.2), 3),
                    "src_packets": rng.randint(1, 4),
                    "dst_packets": rng.randint(1, 4),
                    "src_bytes": rng.randint(64, 256),
                    "dst_bytes": rng.randint(64, 256),
                    "protocol": "icmp",
                    "dst_port": 0,
                    "conn_freq_window": rng.randint(1, 4),
                    "failed_conn_ratio": 0.0,
                    "dns_query_count": 0,
                    "dns_avg_qname_len": 0.0,
                }
            label = "benign"
        else:
            atk = rng.choice(["port_scan", "brute_force", "dns_tunnel", "flood"])
            if atk == "port_scan":
                row = {
                    "duration_sec": round(rng.uniform(0.001, 0.05), 3),
                    "src_packets": rng.randint(1, 3),
                    "dst_packets": rng.randint(0, 1),
                    "src_bytes": rng.randint(54, 180),
                    "dst_bytes": rng.randint(0, 60),
                    "protocol": "tcp",
                    "dst_port": rng.randint(1024, 65000),
                    "conn_freq_window": rng.randint(45, 220),
                    "failed_conn_ratio": round(rng.uniform(0.75, 1.0), 3),
                    "dns_query_count": 0,
                    "dns_avg_qname_len": 0.0,
                }
            elif atk == "brute_force":
                row = {
                    "duration_sec": round(rng.uniform(0.2, 1.8), 3),
                    "src_packets": rng.randint(12, 35),
                    "dst_packets": rng.randint(8, 22),
                    "src_bytes": rng.randint(1200, 4200),
                    "dst_bytes": rng.randint(700, 2200),
                    "protocol": "tcp",
                    "dst_port": rng.choice([22, 3389, 8080]),
                    "conn_freq_window": rng.randint(25, 95),
                    "failed_conn_ratio": round(rng.uniform(0.55, 0.95), 3),
                    "dns_query_count": 0,
                    "dns_avg_qname_len": 0.0,
                }
            elif atk == "dns_tunnel":
                qcnt = rng.randint(18, 65)
                row = {
                    "duration_sec": round(rng.uniform(2.0, 14.0), 3),
                    "src_packets": qcnt,
                    "dst_packets": qcnt,
                    "src_bytes": qcnt * rng.randint(150, 260),
                    "dst_bytes": qcnt * rng.randint(180, 320),
                    "protocol": "udp",
                    "dst_port": 53,
                    "conn_freq_window": rng.randint(18, 70),
                    "failed_conn_ratio": round(rng.uniform(0.05, 0.3), 3),
                    "dns_query_count": qcnt,
                    "dns_avg_qname_len": round(rng.uniform(52.0, 118.0), 2),
                }
            else:  # flood
                sp = rng.randint(150, 600)
                row = {
                    "duration_sec": round(rng.uniform(0.3, 3.0), 3),
                    "src_packets": sp,
                    "dst_packets": rng.randint(0, 10),
                    "src_bytes": sp * rng.randint(400, 1200),
                    "dst_bytes": rng.randint(0, 600),
                    "protocol": rng.choice(["tcp", "udp"]),
                    "dst_port": rng.choice([80, 443]),
                    "conn_freq_window": rng.randint(80, 300),
                    "failed_conn_ratio": round(rng.uniform(0.4, 0.95), 3),
                    "dns_query_count": 0,
                    "dns_avg_qname_len": 0.0,
                }
            label = "suspicious"

        rows.append({"flow_id": flow_id, "timestamp": ts, **row, "label": label})
    return rows


def build_dataset(csv_path: Path, manifest_path: Path, total_rows: int = 1200, seed: int = 20261216) -> dict[str, object]:
    csv_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.parent.mkdir(parents=True, exist_ok=True)

    rows = generate_rows(total_rows=total_rows, seed=seed)
    with csv_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=COLUMNS)
        writer.writeheader()
        writer.writerows(rows)

    digest = hashlib.sha256(csv_path.read_bytes()).hexdigest()
    manifest = {
        "dataset_id": "lab-flows-benchmark",
        "version": "0.1.0",
        "source": "datasets/preprocessing/generate_benchmark_dataset.py",
        "license": "Research-Internal-Synthetic",
        "approved": True,
        "approved_by": "aidre-governance-lab",
        "sha256": digest,
        "row_count": len(rows),
        "seed": seed,
        "limitations": (
            "Synthetic lab distribution generated for deterministic baseline testing; "
            "not a substitute for CICIDS2017/UNSW-NB15 or live deployment evaluation."
        ),
    }
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8")
    return manifest


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Generate Phase 6 benchmark dataset and manifest.")
    parser.add_argument("--csv-out", type=Path, default=Path("datasets/processed/lab_flows_v0.1.0.csv"))
    parser.add_argument("--manifest-out", type=Path, default=Path("datasets/manifests/lab_flows_v0.1.0.manifest.json"))
    parser.add_argument("--rows", type=int, default=1200)
    args = parser.parse_args()
    info = build_dataset(args.csv_out, args.manifest_out, total_rows=args.rows)
    print(json.dumps(info, indent=2))

