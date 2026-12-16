"""Section 7 Graduated AI Risk-Based Response Engine (Levels 0-4)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class RiskDecision:
    level: int
    state: str
    suggested_response: str
    decision_source: str
    evidence_refs: tuple[str, ...]
    requires_human_approval: bool
    rollback_method: str


def evaluate_graduated_response(
    evidence_refs: list[str],
    signature_match: bool = False,
    ioc_match: bool = False,
    ml_anomaly_score: float | None = None,
    ai_compromise_suspected: bool = False,
) -> RiskDecision:
    """Map distinct evidence types to Levels 0-4 without conflating anomaly scores with probabilities."""
    refs = tuple(evidence_refs)

    # Level 4 takes highest priority: AI compromise containment
    if ai_compromise_suspected:
        return RiskDecision(
            level=4,
            state="AI compromise suspected",
            suggested_response="Isolate affected AI functions, revoke credentials, preserve evidence, enforce trusted baseline policies.",
            decision_source="aidre-containment",
            evidence_refs=refs,
            requires_human_approval=False,
            rollback_method="Re-enable AI only after integrity & health checks pass; baseline nftables remains active.",
        )

    # Level 3: Confirmed threat requires deterministic signature or corroborated IOC + anomaly evidence
    if signature_match and (ioc_match or (ml_anomaly_score is not None and ml_anomaly_score >= 0.7)):
        return RiskDecision(
            level=3,
            state="Confirmed threat",
            suggested_response="Enforce a validated and authorized blocking policy via PolicyDeployer.",
            decision_source="corroborated-signature-and-intel",
            evidence_refs=refs,
            requires_human_approval=True,
            rollback_method="policy_applier.py rollback -> restores known_good.nft",
        )

    # Level 2: Elevated risk (signature/IOC alone or high ML score corroborated with elevated context)
    if signature_match or ioc_match or (ml_anomaly_score is not None and ml_anomaly_score >= 0.85):
        return RiskDecision(
            level=2,
            state="Elevated risk",
            suggested_response="Apply narrowly scoped rate limits or restrictions where justified.",
            decision_source="signature-ioc-or-high-anomaly",
            evidence_refs=refs,
            requires_human_approval=True,
            rollback_method="policy_applier.py rollback -> restores known_good.nft",
        )

    # Level 1: Suspicious ML anomaly alone never triggers automatic blocking
    if ml_anomaly_score is not None and ml_anomaly_score >= 0.65:
        return RiskDecision(
            level=1,
            state="Suspicious",
            suggested_response="Increase telemetry and correlate evidence; do not block solely on an uncalibrated ML score.",
            decision_source="ml-anomaly-advisory",
            evidence_refs=refs,
            requires_human_approval=False,
            rollback_method="No policy change applied",
        )

    return RiskDecision(
        level=0,
        state="Normal",
        suggested_response="Allow according to baseline policy and monitor.",
        decision_source="baseline-policy",
        evidence_refs=refs,
        requires_human_approval=False,
        rollback_method="No policy change applied",
    )

