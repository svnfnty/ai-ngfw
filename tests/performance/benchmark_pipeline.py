"""Phase 10 Performance & Latency Benchmark (Event Normalization + Policy Compilation)."""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
for _p in (
    REPO_ROOT / "event-processing" / "normalizer",
    REPO_ROOT / "policy-engine" / "validation",
):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from normalizer import normalize_suricata_record  # noqa: E402
from policy_schema import PolicyDocument, compile_nftables  # noqa: E402


def run_benchmark(event_count: int = 2000, policy_count: int = 500) -> dict[str, float | int]:
    sample_eve = {
        "timestamp": "2026-12-16T03:00:00.000000+0000",
        "flow_id": 12345,
        "event_type": "alert",
        "src_ip": "172.28.10.10",
        "src_port": 44100,
        "dest_ip": "172.28.20.10",
        "dest_port": 80,
        "proto": "TCP",
        "alert": {"signature": "AI-NGFW BENCH Probe", "severity": 2},
    }

    t0 = time.perf_counter()
    for i in range(event_count):
        rec = dict(sample_eve, flow_id=i)
        normalize_suricata_record(rec, "bench.json")
    ev_elapsed = time.perf_counter() - t0

    sample_pol = {
        "policy_id": "bench-pol",
        "version": "1.0.0",
        "default_forward_policy": "drop",
        "rules": [
            {
                "rule_id": "allow-http",
                "action": "accept",
                "direction": "forward",
                "protocol": "tcp",
                "src_cidr": "172.28.10.0/24",
                "dst_cidr": "172.28.20.0/24",
                "dst_port": 80,
            },
            {
                "rule_id": "rate-icmp",
                "action": "accept",
                "direction": "forward",
                "protocol": "icmp",
                "src_cidr": "172.28.10.0/24",
                "dst_cidr": "172.28.20.0/24",
                "rate_limit": "5/second",
            },
        ],
    }

    t1 = time.perf_counter()
    for _ in range(policy_count):
        doc = PolicyDocument.from_dict(sample_pol)
        compile_nftables(doc)
    pol_elapsed = time.perf_counter() - t1

    return {
        "events_benchmarked": event_count,
        "event_normalization_eps": round(event_count / max(ev_elapsed, 1e-6), 1),
        "policies_benchmarked": policy_count,
        "policy_compile_avg_ms": round((pol_elapsed / policy_count) * 1000.0, 4),
    }


if __name__ == "__main__":
    print(json.dumps(run_benchmark(), indent=2))

