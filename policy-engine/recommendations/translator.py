"""Translate validated LLM MitigationDrafts into Phase 4 PolicyDocument candidates.

LLM recommendations are strictly advisory and enter as `pending_approval`.
They pass Phase 4 schema validation before they can even be queued for human approval.
"""

from __future__ import annotations

import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

_REPO_ROOT = Path(__file__).resolve().parents[2]
_VAL_DIR = str(_REPO_ROOT / "policy-engine" / "validation")
if _VAL_DIR not in sys.path:
    sys.path.insert(0, _VAL_DIR)

from policy_schema import PolicyDocument, compile_nftables  # noqa: E402


def build_candidate_policy_from_report(
    report_dict: dict[str, Any],
    policy_version: str = "0.6.0-rec1",
    now: datetime | None = None,
) -> dict[str, Any]:
    """Convert an AnalystReport dict into a validated pending_approval recommendation."""
    current_time = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    mitigations = report_dict.get("recommended_mitigations") or []
    incident_id = str(report_dict.get("incident_id", "inc"))

    rules: list[dict[str, Any]] = []
    for idx, mit in enumerate(mitigations, start=1):
        raw_action = str(mit["action"]).lower()
        nft_action = "accept" if raw_action == "rate_limit" else raw_action
        ttl = int(mit.get("ttl_minutes", 60))
        expires_at = (current_time + timedelta(minutes=ttl)).isoformat()

        rule_dict: dict[str, Any] = {
            "rule_id": f"rec-{incident_id[:20]}-{idx}",
            "action": nft_action,
            "direction": "forward",
            "protocol": str(mit["protocol"]).lower(),
            "src_cidr": str(mit["src_cidr"]),
            "dst_cidr": str(mit["dst_cidr"]),
            "dst_port": mit.get("dst_port"),
            "rate_limit": mit.get("rate_limit"),
            "expires_at": expires_at,
            "log": True,
            "comment": f"LLM rec for {incident_id[:24]}",
        }
        rules.append(rule_dict)

    candidate_policy = {
        "policy_id": f"rec-{incident_id[:32]}",
        "version": policy_version,
        "default_forward_policy": "drop",
        "description": f"Pending recommendation for incident {incident_id[:32]}",
        "rules": rules,
    }

    # Validate candidate policy immediately through Phase 4 schema & compiler
    doc = PolicyDocument.from_dict(candidate_policy)
    compiled_nft, _ = compile_nftables(doc, now=current_time)

    return {
        "recommendation_id": f"rec_{incident_id}_{policy_version}",
        "incident_id": incident_id,
        "status": "pending_approval",
        "decision_source": "llm-analyst",
        "model_name": report_dict.get("model_name"),
        "prompt_version": report_dict.get("prompt_version"),
        "evidence_event_ids": list(report_dict.get("correlated_event_ids") or []),
        "candidate_policy": candidate_policy,
        "compiled_preview": compiled_nft,
    }

