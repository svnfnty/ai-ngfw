"""Human authorization gate for AI-drafted policy recommendations."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any


class ApprovalError(ValueError):
    """Raised when an unauthorized or invalid approval transition is attempted."""


_AI_CALLERS = frozenset({"llm-analyst", "ml-engine", "ai", "system-auto"})


def approve_recommendation(
    recommendation: dict[str, Any],
    approver_id: str,
    note: str = "",
) -> dict[str, Any]:
    """Approve a pending recommendation; forbids AI self-approval."""
    clean_approver = approver_id.strip()
    if not clean_approver or clean_approver.lower() in _AI_CALLERS:
        raise ApprovalError(f"Approval requires a human operator identity, got {approver_id!r}")

    if recommendation.get("status") != "pending_approval":
        raise ApprovalError(f"Cannot approve recommendation in status {recommendation.get('status')!r}")

    return {
        **recommendation,
        "status": "approved",
        "approved_by": clean_approver,
        "approved_at": datetime.now(timezone.utc).isoformat(),
        "approval_note": note.strip()[:240],
    }


def reject_recommendation(
    recommendation: dict[str, Any],
    reviewer_id: str,
    reason: str,
) -> dict[str, Any]:
    clean_reviewer = reviewer_id.strip()
    if not clean_reviewer:
        raise ApprovalError("reviewer_id is required")
    if recommendation.get("status") != "pending_approval":
        raise ApprovalError(f"Cannot reject recommendation in status {recommendation.get('status')!r}")

    return {
        **recommendation,
        "status": "rejected",
        "rejected_by": clean_reviewer,
        "rejected_at": datetime.now(timezone.utc).isoformat(),
        "rejection_reason": reason.strip()[:240],
    }

