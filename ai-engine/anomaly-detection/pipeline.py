"""Phase 6 ML Training & Evaluation Pipeline (Isolation Forest & Random Forest)."""

from __future__ import annotations

import argparse
import json
import math
import sys
from pathlib import Path
from typing import Any

_REPO_ROOT = Path(__file__).resolve().parents[2]
for _p in (
    _REPO_ROOT / "ai-defense" / "dataset-governance",
    _REPO_ROOT / "ai-defense" / "model-integrity",
    _REPO_ROOT / "ai-engine" / "feature-extractor",
):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from features import FEATURE_NAMES, RAW_DATASET_COLUMNS, extract_feature_vector  # noqa: E402
from governance import load_and_validate_csv, temporal_flow_split, verify_dataset_manifest  # noqa: E402
from signing import sign_model_release  # noqa: E402

VALID_LABELS = frozenset({"benign", "suspicious"})


def compute_classification_metrics(y_true: list[int], y_pred: list[int]) -> dict[str, Any]:
    """Compute binary precision, recall, F1, false-positive rate, and confusion counts."""
    tp = sum(1 for yt, yp in zip(y_true, y_pred) if yt == 1 and yp == 1)
    fp = sum(1 for yt, yp in zip(y_true, y_pred) if yt == 0 and yp == 1)
    tn = sum(1 for yt, yp in zip(y_true, y_pred) if yt == 0 and yp == 0)
    fn = sum(1 for yt, yp in zip(y_true, y_pred) if yt == 1 and yp == 0)

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0

    return {
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "false_positive_rate": round(fpr, 4),
        "confusion_matrix": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
        "support": len(y_true),
    }


def _compute_feature_baseline(vectors: list[list[float]]) -> dict[str, dict[str, float]]:
    baseline: dict[str, dict[str, float]] = {}
    n = max(1, len(vectors))
    for col_idx, name in enumerate(FEATURE_NAMES):
        col_vals = [row[col_idx] for row in vectors]
        mean = sum(col_vals) / n
        var = sum((v - mean) ** 2 for v in col_vals) / n
        baseline[name] = {
            "mean": round(mean, 6),
            "std": round(math.sqrt(var), 6),
        }
    return baseline


def _rows_to_xy(rows: list[dict[str, Any]]) -> tuple[list[list[float]], list[int]]:
    xs = [extract_feature_vector(r) for r in rows]
    ys = [1 if str(r["label"]).strip().lower() == "suspicious" else 0 for r in rows]
    return xs, ys


def train_and_evaluate(
    model_name: str,
    model_version: str,
    csv_path: Path,
    manifest_path: Path,
    output_dir: Path,
    signing_key: bytes,
    seed: int = 42,
) -> dict[str, Any]:
    import joblib  # type: ignore[import-not-found]
    import numpy as np  # type: ignore[import-not-found]
    from sklearn.ensemble import IsolationForest, RandomForestClassifier  # type: ignore[import-not-found]
    from sklearn.pipeline import Pipeline  # type: ignore[import-not-found]
    from sklearn.preprocessing import StandardScaler  # type: ignore[import-not-found]

    manifest = verify_dataset_manifest(csv_path, manifest_path)
    rows = load_and_validate_csv(csv_path, RAW_DATASET_COLUMNS, VALID_LABELS)
    train_rows, val_rows, test_rows = temporal_flow_split(rows)

    x_train, y_train = _rows_to_xy(train_rows)
    x_val, y_val = _rows_to_xy(val_rows)
    x_test, y_test = _rows_to_xy(test_rows)

    if model_name == "isolation-forest":
        # Train Isolation Forest exclusively on benign training flows (unsupervised baseline)
        benign_train = [x for x, y in zip(x_train, y_train) if y == 0]
        estimator = Pipeline([
            ("scaler", StandardScaler()),
            ("iforest", IsolationForest(n_estimators=150, contamination=0.05, random_state=seed)),
        ])
        estimator.fit(np.asarray(benign_train, dtype=float))

        # Calibrate decision score orientation: higher anomaly_score = more anomalous in [0, 1]
        val_raw = -estimator.decision_function(np.asarray(x_val, dtype=float))
        score_min = float(np.min(val_raw))
        score_max = float(np.max(val_raw))

        def _predict_if(x_mat: list[list[float]]) -> list[int]:
            preds = estimator.predict(np.asarray(x_mat, dtype=float))
            return [1 if int(p) == -1 else 0 for p in preds]

        val_metrics = compute_classification_metrics(y_val, _predict_if(x_val))
        test_metrics = compute_classification_metrics(y_test, _predict_if(x_test))
        bundle: dict[str, Any] = {
            "model_name": "isolation-forest",
            "model_version": model_version,
            "feature_names": list(FEATURE_NAMES),
            "estimator": estimator,
            "score_bounds": {"min": score_min, "max": score_max},
            "calibrated_confidence": False,
            "baseline_stats": _compute_feature_baseline(benign_train),
        }
        limitations = (
            "Unsupervised anomaly score is not a calibrated probability (confidence=null). "
            "Trained on benign-only synthetic split; threshold relies on contamination=0.05."
        )
    elif model_name == "random-forest":
        estimator = RandomForestClassifier(
            n_estimators=150,
            max_depth=12,
            class_weight="balanced",
            random_state=seed,
        )
        estimator.fit(np.asarray(x_train, dtype=float), np.asarray(y_train, dtype=int))
        val_preds = [int(p) for p in estimator.predict(np.asarray(x_val, dtype=float))]
        test_preds = [int(p) for p in estimator.predict(np.asarray(x_test, dtype=float))]
        val_metrics = compute_classification_metrics(y_val, val_preds)
        test_metrics = compute_classification_metrics(y_test, test_preds)
        bundle = {
            "model_name": "random-forest",
            "model_version": model_version,
            "feature_names": list(FEATURE_NAMES),
            "estimator": estimator,
            "calibrated_confidence": False,
            "baseline_stats": _compute_feature_baseline(x_train),
        }
        limitations = (
            "Supervised classifier evaluated on held-out temporal split; raw tree vote "
            "frequencies are uncalibrated unless Platt/isotonic calibration is added."
        )
    else:
        raise ValueError(f"Unsupported model_name: {model_name!r}")

    output_dir.mkdir(parents=True, exist_ok=True)
    artifact_path = output_dir / f"{model_name}-{model_version}.joblib"
    joblib.dump(bundle, artifact_path)

    eval_report = {
        "model": model_name,
        "model_version": model_version,
        "dataset": {
            "dataset_id": manifest.dataset_id,
            "version": manifest.version,
            "sha256": manifest.sha256,
            "splits": {"train": len(train_rows), "val": len(val_rows), "test": len(test_rows)},
        },
        "validation_metrics": val_metrics,
        "test_metrics": test_metrics,
        "limitations": limitations,
    }
    report_path = output_dir / f"{model_name}-{model_version}.eval.json"
    report_path.write_text(json.dumps(eval_report, indent=2, sort_keys=True), encoding="utf-8")

    release = sign_model_release(
        artifact_path,
        metadata={
            "model": model_name,
            "model_version": model_version,
            "dataset_sha256": manifest.sha256,
            "test_f1": test_metrics["f1"],
            "test_fpr": test_metrics["false_positive_rate"],
        },
        signing_key=signing_key,
    )
    return {"evaluation": eval_report, "release": release}


def main() -> int:
    import os

    parser = argparse.ArgumentParser(description="Train and sign a Phase 6 ML model.")
    parser.add_argument("--model", choices=["isolation-forest", "random-forest"], required=True)
    parser.add_argument("--version", default="0.1.0")
    parser.add_argument("--csv", type=Path, default=Path("datasets/processed/lab_flows_v0.1.0.csv"))
    parser.add_argument("--manifest", type=Path, default=Path("datasets/manifests/lab_flows_v0.1.0.manifest.json"))
    parser.add_argument("--output-dir", type=Path, default=Path("ai-engine/model-registry/artifacts"))
    args = parser.parse_args()

    raw_key = os.environ.get("AI_NGFW_MODEL_HMAC_KEY", "dev-lab-model-signing-key")
    result = train_and_evaluate(
        model_name=args.model,
        model_version=args.version,
        csv_path=args.csv,
        manifest_path=args.manifest,
        output_dir=args.output_dir,
        signing_key=raw_key.encode("utf-8"),
    )
    print(json.dumps(result["evaluation"], indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

