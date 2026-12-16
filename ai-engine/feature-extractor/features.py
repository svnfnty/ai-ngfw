"""Deterministic network flow feature extraction for ML anomaly detection & classification."""

from __future__ import annotations

import math
from typing import Any

PROTO_MAP: dict[str, float] = {
    "icmp": 1.0,
    "tcp": 6.0,
    "udp": 17.0,
}

FEATURE_NAMES: tuple[str, ...] = (
    "duration_sec",
    "src_packets",
    "dst_packets",
    "src_bytes",
    "dst_bytes",
    "proto_num",
    "dst_port",
    "conn_freq_window",
    "failed_conn_ratio",
    "dns_query_count",
    "dns_avg_qname_len",
    "bytes_per_packet",
    "src_dst_byte_ratio",
)

RAW_DATASET_COLUMNS: tuple[str, ...] = (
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
)


def encode_protocol(proto: Any) -> float:
    return PROTO_MAP.get(str(proto or "").strip().lower(), 0.0)


def extract_feature_vector(record: dict[str, Any]) -> list[float]:
    """Extract a fixed-order numeric feature vector from a flow record."""
    duration = max(0.0, float(record.get("duration_sec", 0.0)))
    src_pkts = max(0.0, float(record.get("src_packets", 0.0)))
    dst_pkts = max(0.0, float(record.get("dst_packets", 0.0)))
    src_bytes = max(0.0, float(record.get("src_bytes", 0.0)))
    dst_bytes = max(0.0, float(record.get("dst_bytes", 0.0)))
    proto_num = encode_protocol(record.get("protocol"))
    dst_port = max(0.0, min(65535.0, float(record.get("dst_port", 0.0))))
    conn_freq = max(0.0, float(record.get("conn_freq_window", 0.0)))
    failed_ratio = max(0.0, min(1.0, float(record.get("failed_conn_ratio", 0.0))))
    dns_count = max(0.0, float(record.get("dns_query_count", 0.0)))
    dns_qlen = max(0.0, float(record.get("dns_avg_qname_len", 0.0)))

    total_pkts = src_pkts + dst_pkts
    total_bytes = src_bytes + dst_bytes
    bytes_per_packet = total_bytes / total_pkts if total_pkts > 0.0 else 0.0
    src_dst_byte_ratio = src_bytes / (dst_bytes + 1.0)

    vector = [
        duration,
        src_pkts,
        dst_pkts,
        src_bytes,
        dst_bytes,
        proto_num,
        dst_port,
        conn_freq,
        failed_ratio,
        dns_count,
        dns_qlen,
        bytes_per_packet,
        src_dst_byte_ratio,
    ]
    if any(not math.isfinite(v) for v in vector):
        raise ValueError("Extracted feature vector contains non-finite value")
    return vector

