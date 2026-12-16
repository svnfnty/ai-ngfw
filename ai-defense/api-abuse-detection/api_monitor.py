"""Phase 10 API Behavior & Schema Anomaly Monitor."""

from __future__ import annotations

import re
from typing import Any

_SQLI_OR_TRAVERSAL_RE = re.compile(
    r"(?i)(\.\./|\.\.\\|union\s+select|or\s+1=1|<script\b|/etc/passwd)"
)


def evaluate_api_request(
    method: str,
    path: str,
    allowed_routes: dict[str, set[str]],
    body_text: str = "",
    error_rate: float = 0.0,
) -> dict[str, Any]:
    """Validate API endpoint/method conformance and detect probing or payload anomalies."""
    norm_method = method.strip().upper()
    norm_path = path.split("?", 1)[0].strip()
    findings: list[str] = []

    allowed_methods = allowed_routes.get(norm_path)
    if allowed_methods is None:
        findings.append("unknown_api_endpoint")
    elif norm_method not in allowed_methods:
        findings.append(f"disallowed_method:{norm_method}")

    if _SQLI_OR_TRAVERSAL_RE.search(path) or _SQLI_OR_TRAVERSAL_RE.search(body_text):
        findings.append("injection_or_traversal_pattern")

    if error_rate >= 0.6:
        findings.append("elevated_4xx_5xx_probing")

    return {
        "method": norm_method,
        "path": norm_path,
        "findings": findings,
        "blocked": len(findings) > 0,
    }

