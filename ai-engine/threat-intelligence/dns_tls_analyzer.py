"""Phase 10 DNS Behavior & TLS Metadata Security Analyzers."""

from __future__ import annotations

import math
from collections import Counter
from typing import Any

DEPRECATED_TLS_VERSIONS = frozenset({"sslv2", "sslv3", "tlsv1", "tlsv1.0", "tlsv1.1", "tls 1.0", "tls 1.1"})
SUSPICIOUS_TLDS = frozenset({"zip", "top", "xyz", "tk", "pw"})


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def analyze_dns_behavior(
    qname: str,
    nxdomain_ratio: float = 0.0,
    query_rate_per_min: float = 1.0,
) -> dict[str, Any]:
    """Evaluate DNS query for tunneling, DGA entropy, or suspicious NXDOMAIN bursts."""
    domain = qname.strip().lower().rstrip(".")
    labels = [lbl for lbl in domain.split(".") if lbl]
    longest_label = max((len(lbl) for lbl in labels), default=0)
    lead_label = labels[0] if labels else ""
    entropy = round(shannon_entropy(lead_label), 4)
    tld = labels[-1] if labels else ""

    findings: list[str] = []
    if len(domain) >= 60 or longest_label >= 36:
        findings.append("excessive_qname_length")
    if entropy >= 3.6 and len(lead_label) >= 12:
        findings.append("high_subdomain_entropy")
    if nxdomain_ratio >= 0.5 and query_rate_per_min >= 20.0:
        findings.append("high_nxdomain_burst")
    if tld in SUSPICIOUS_TLDS:
        findings.append(f"watchlisted_tld:{tld}")

    return {
        "qname": domain,
        "entropy": entropy,
        "longest_label": longest_label,
        "findings": findings,
        "suspicious": len(findings) > 0,
    }


def analyze_tls_metadata(tls_record: dict[str, Any]) -> dict[str, Any]:
    """Inspect encrypted-traffic metadata (SNI, version, cert status) without TLS MITM."""
    version = str(tls_record.get("version", "")).strip()
    sni = str(tls_record.get("sni") or tls_record.get("server_name") or "").strip().lower()
    self_signed = bool(tls_record.get("self_signed", False))
    expired = bool(tls_record.get("expired", False))
    ja3 = str(tls_record.get("ja3") or "").strip()

    findings: list[str] = []
    if version.lower() in DEPRECATED_TLS_VERSIONS:
        findings.append(f"deprecated_tls_version:{version}")
    if not sni:
        findings.append("missing_sni")
    if self_signed:
        findings.append("self_signed_certificate")
    if expired:
        findings.append("expired_certificate")

    return {
        "sni": sni or None,
        "version": version or None,
        "ja3": ja3 or None,
        "findings": findings,
        "suspicious": len(findings) > 0,
    }

