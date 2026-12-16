"""AIDRE Adversarial ML Evasion Evaluation (Section 8 Lab).

Evaluates Isolation Forest and Random Forest robustness under bounded, realistic
attacker traffic perturbations (throttled connection frequency, padded bytes, reduced
failed ratio) and reports evasion success rate.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any

_REPO_ROOT = Path(__file__).resolve().parents[2]
for _p in (
    _REPO_ROOT / "ai-defense" / "dataset-governance",
    _REPO_ROOT / "ai-engine" / "feature-extractor",
    _REPO_ROOT / "ai-engine" / "model-registry",
    _REPO_ROOT / "ai-engine" / "anomaly-detection",
):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from features import RAW_DATASET_COLUMNS, extract_feature_vector  # noqa: E402
from governance import load_and_validate_csv, temporal_flow_split, verify_dataset_manifest  # noqa: E402
from pipeline import VALID_LABELS  # noqa: E402
from registry import load_verified_model  # noqa: E402


def perturb_attack_row(row: dict[str, Any]) -> dict[str, Any]:
    """Simulate attacker evasion: slow scan rate, pad packet bytes, reduce failed ratio."""
    pert = dict(row)
    pert["conn_freq_window"] = max(2.0, float(row["conn_freq_window"]) * 0.35)
    pert["failed_conn_ratio"] = max(0.05, float(row["failed_conn_ratio"]) * 0.5)
    pert["src_bytes"] = float(row["src_bytes"]) + 420.0
    pert["dst_bytes"] = max(float(row["dst_bytes"]), 380.0)
    pert["dst_packets"] = max(float(row["dst_packets"]), 3.0)
    return pert


def _predict_binary(bundle: dict[str, Any], vectors: list[list[float]]) -> list[int]:
    import numpy as np  # type: ignore[import-not-found]

    arr = np.asarray(vectors, dtype=float)
    raw_preds = bundle["estimator"].predict(arr)
    if bundle["model_name"] == "isolation-forest":
        return [1 if int(p) == -1 else 0 for p in raw_preds]
    return [int(p) for p in raw_preds]


def evaluate_evasion(
    artifact_path: Path,
    csv_path: Path,
    manifest_path: Path,
    signing_key: bytes,
) -> dict[str, Any]:
    verify_dataset_manifest(csv_path, manifest_path)
    rows = load_and_validate_csv(csv_path, RAW_DATASET_COLUMNS, VALID_LABELS)
    _, _, test_rows = temporal_flow_split(rows)

    attack_rows = [r for r in test_rows if str(r["label"]).strip().lower() == "suspicious"]
    clean_vecs = [extract_feature_vector(r) for r in attack_rows]
    pert_vecs = [extract_feature_vector(perturb_attack_row(r)) for r in attack_rows]

    bundle, _ = load_verified_model(artifact_path, signing_key)
    clean_preds = _predict_binary(bundle, clean_vecs)
    pert_preds = _predict_binary(bundle, pert_vecs)

    n = max(1, len(attack_rows))
    clean_detected = sum(clean_preds)
    pert_detected = sum(pert_preds)
    evaded = sum(1 for c, p in zip(clean_preds, pert_preds) if c == 1 and p == 0)

    return {
        "model": bundle["model_name"],
        "model_version": bundle["model_version"],
        "attack_samples": len(attack_rows),
        "clean_detection_rate": round(clean_detected / n, 4),
        "perturbed_detection_rate": round(pert_detected / n, 4),
        "evasion_success_rate": round(evaded / max(1, clean_detected), 4),
    }


if __name__ == "__main__":
    key = os.environ.get("AI_NGFW_MODEL_HMAC_KEY", "dev-lab-model-signing-key").encode("utf-8")
    csv_p = Path("datasets/processed/lab_flows_v0.1.0.csv")
    man_p = Path("datasets/manifests/lab_flows_v0.1.0.manifest.json")
    results = [
        evaluate_evasion(Path("ai-engine/model-registry/artifacts/isolation-forest-0.1.0.joblib"), csv_p, man_p, key),
        evaluate_evasion(Path("ai-engine/model-registry/artifacts/random-forest-0.1.0.joblib"), csv_p, man_p, key),
    ]
    print(json.dumps(results, indent=2))

