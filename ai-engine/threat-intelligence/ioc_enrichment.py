"""Phase 10 Threat Intelligence IOC Enrichment & Reputation Matching."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class IocEntry:
    indicator: str
    indicator_type: str  # ip, domain, user_agent
    severity: str
    source: str


DEFAULT_IOC_FEED: tuple[IocEntry, ...] = (
    IocEntry("ai-ngfw-scanner", "user_agent", "medium", "lab-internal-feed"),
    IocEntry("c2.malicious.lab", "domain", "high", "lab-ioc-feed"),
    IocEntry("198.51.100.77", "ip", "high", "lab-ioc-feed"),
)


def enrich_event_with_iocs(
    event: dict[str, Any],
    ioc_feed: tuple[IocEntry, ...] = DEFAULT_IOC_FEED,
) -> list[dict[str, str]]:
    """Match normalized event IPs, DNS queries, and User-Agents against an IOC feed."""
    matches: list[dict[str, str]] = []
    src_ip = str(event.get("src_ip") or "").strip()
    dst_ip = str(event.get("dst_ip") or "").strip()
    meta = event.get("metadata") if isinstance(event.get("metadata"), dict) else {}

    dns_query = str(((meta.get("dns") or {}).get("rrname") or meta.get("query") or "")).strip().lower()
    http_ua = str(((meta.get("http") or {}).get("http_user_agent") or meta.get("user_agent") or "")).strip().lower()

    for entry in ioc_feed:
        ind = entry.indicator.lower()
        if entry.indicator_type == "ip" and ind in {src_ip, dst_ip}:
            matches.append({"indicator": entry.indicator, "type": "ip", "severity": entry.severity, "source": entry.source})
        elif entry.indicator_type == "domain" and dns_query and (dns_query == ind or dns_query.endswith("." + ind)):
            matches.append({"indicator": entry.indicator, "type": "domain", "severity": entry.severity, "source": entry.source})
        elif entry.indicator_type == "user_agent" and http_ua and ind in http_ua:
            matches.append({"indicator": entry.indicator, "type": "user_agent", "severity": entry.severity, "source": entry.source})
    return matches

