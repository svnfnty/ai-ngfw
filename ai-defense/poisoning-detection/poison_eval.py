"""AIDRE Training Data Poisoning Simulation & Governance Verification (Section 8)."""

from __future__ import annotations

import json
import random
import sys
from pathlib import Path
from typing import Any

_REPO_ROOT = Path(__file__).resolve().parents[2]
for _p in (
    _REPO_ROOT / "ai-defense" / "dataset-governance",
    _REPO_ROOT / "ai-engine" / "feature-extractor",
    _REPO_ROOT / "ai-engine" / "anomaly-detection",
):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from features import RAW_DATASET_COLUMNS, extract_feature_vector  # noqa: E402
from governance import load_and_validate_csv, temporal_flow_split, verify_dataset_manifest  # noqa: E402
from pipeline import VALID_LABELS, compute_classification_metrics  # noqa: E402


def simulate_label_flip_poisoning(
    csv_path: Path,
    manifest_path: Path,
    flip_rates: tuple[float, ...] = (0.0, 0.10, 0.25),
    seed: int = 99,
) -> list[dict[str, Any]]:
    import numpy as np  # type: ignore[import-not-found]
    from sklearn.ensemble import RandomForestClassifier  # type: ignore[import-not-found]

    verify_dataset_manifest(csv_path, manifest_path)
    rows = load_and_validate_csv(csv_path, RAW_DATASET_COLUMNS, VALID_LABELS)
    train_rows, _, test_rows = temporal_flow_split(rows)

    x_train = np.asarray([extract_feature_vector(r) for r in train_rows], dtype=float)
    y_train_clean = [1 if str(r["label"]).strip().lower() == "suspicious" else 0 for r in train_rows]
    x_test = np.asarray([extract_feature_vector(r) for r in test_rows], dtype=float)
    y_test = [1 if str(r["label"]).strip().lower() == "suspicious" else 0 for r in test_rows]

    reports: list[dict[str, Any]] = []
    for rate in flip_rates:
        rng = random.Random(seed)
        y_poisoned = list(y_train_clean)
        flip_count = int(len(y_poisoned) * rate)
        for idx in rng.sample(range(len(y_poisoned)), k=flip_count):
            y_poisoned[idx] = 1 - y_poisoned[idx]

        clf = RandomForestClassifier(n_estimators=100, max_depth=12, class_weight="balanced", random_state=42)
        clf.fit(x_train, np.asarray(y_poisoned, dtype=int))
        preds = [int(p) for p in clf.predict(x_test)]
        metrics = compute_classification_metrics(y_test, preds)
        reports.append({
            "poison_flip_rate": rate,
            "flipped_labels": flip_count,
            "test_f1": metrics["f1"],
            "test_fpr": metrics["false_positive_rate"],
            "test_recall": metrics["recall"],
        })
    return reports


if __name__ == "__main__":
    csv_p = Path("datasets/processed/lab_flows_v0.1.0.csv")
    man_p = Path("datasets/manifests/lab_flows_v0.1.0.manifest.json")
    print(json.dumps(simulate_label_flip_poisoning(csv_p, man_p), indent=2))

