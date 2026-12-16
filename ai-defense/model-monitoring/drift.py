"""AIDRE Model Drift Monitor: compares live inference feature distributions to training baseline."""

from __future__ import annotations

from typing import Any


def evaluate_feature_drift(
    baseline_stats: dict[str, dict[str, float]],
    feature_names: tuple[str, ...] | list[str],
    recent_vectors: list[list[float]],
    z_threshold: float = 3.0,
) -> dict[str, Any]:
    """Compute per-feature Z-score mean shifts relative to training baseline."""
    if not recent_vectors:
        return {"sample_count": 0, "drifted_features": [], "drift_detected": False}

    n = len(recent_vectors)
    drifted: list[dict[str, float | str]] = []

    for idx, name in enumerate(feature_names):
        ref = baseline_stats.get(name)
        if not ref:
            continue
        ref_mean = float(ref["mean"])
        ref_std = max(float(ref["std"]), 1e-6)
        cur_mean = sum(vec[idx] for vec in recent_vectors) / n
        z_shift = abs(cur_mean - ref_mean) / ref_std
        if z_shift >= z_threshold:
            drifted.append({
                "feature": name,
                "baseline_mean": round(ref_mean, 4),
                "current_mean": round(cur_mean, 4),
                "z_shift": round(z_shift, 4),
            })

    return {
        "sample_count": n,
        "z_threshold": z_threshold,
        "drifted_features": drifted,
        "drift_detected": len(drifted) > 0,
    }

