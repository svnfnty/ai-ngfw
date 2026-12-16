"""Unit tests for Phase 6 AIDRE dataset governance, feature extraction, integrity, drift, and rate limit."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
for sub in (
    REPO_ROOT / "ai-defense" / "dataset-governance",
    REPO_ROOT / "ai-defense" / "model-integrity",
    REPO_ROOT / "ai-defense" / "model-monitoring",
    REPO_ROOT / "ai-defense" / "api-abuse-detection",
    REPO_ROOT / "ai-engine" / "feature-extractor",
    REPO_ROOT / "ai-engine" / "anomaly-detection",
    REPO_ROOT / "datasets" / "preprocessing",
):
    if str(sub) not in sys.path:
        sys.path.insert(0, str(sub))

from drift import evaluate_feature_drift  # noqa: E402
from features import FEATURE_NAMES, RAW_DATASET_COLUMNS, extract_feature_vector  # noqa: E402
from generate_benchmark_dataset import build_dataset  # noqa: E402
from governance import (  # noqa: E402
    DatasetGovernanceError,
    load_and_validate_csv,
    temporal_flow_split,
    verify_dataset_manifest,
)
from limiter import SlidingWindowRateLimiter  # noqa: E402
from pipeline import compute_classification_metrics  # noqa: E402
from signing import ModelIntegrityError, sign_model_release, verify_model_release  # noqa: E402


class Phase6GovernanceTests(unittest.TestCase):
    def test_dataset_manifest_approval_and_leak_free_split(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            csv_path = root / "flows.csv"
            manifest_path = root / "flows.manifest.json"
            build_dataset(csv_path, manifest_path, total_rows=100, seed=7)

            manifest = verify_dataset_manifest(csv_path, manifest_path)
            self.assertTrue(manifest.approved)

            rows = load_and_validate_csv(csv_path, RAW_DATASET_COLUMNS, frozenset({"benign", "suspicious"}))
            train, val, test = temporal_flow_split(rows)
            self.assertEqual(len(train) + len(val) + len(test), 100)
            self.assertLessEqual(max(float(r["timestamp"]) for r in train), min(float(r["timestamp"]) for r in val))
            self.assertLessEqual(max(float(r["timestamp"]) for r in val), min(float(r["timestamp"]) for r in test))

            # Unapproved manifest must be rejected
            raw_m = json.loads(manifest_path.read_text(encoding="utf-8"))
            raw_m["approved"] = False
            manifest_path.write_text(json.dumps(raw_m), encoding="utf-8")
            with self.assertRaises(DatasetGovernanceError):
                verify_dataset_manifest(csv_path, manifest_path)

    def test_feature_extraction_and_metrics(self) -> None:
        vec = extract_feature_vector({
            "duration_sec": 0.5,
            "src_packets": 4,
            "dst_packets": 4,
            "src_bytes": 400,
            "dst_bytes": 800,
            "protocol": "TCP",
            "dst_port": 80,
            "conn_freq_window": 2,
            "failed_conn_ratio": 0.0,
            "dns_query_count": 0,
            "dns_avg_qname_len": 0.0,
        })
        self.assertEqual(len(vec), len(FEATURE_NAMES))
        self.assertEqual(vec[5], 6.0)
        self.assertAlmostEqual(vec[11], 150.0)

        metrics = compute_classification_metrics([1, 1, 0, 0], [1, 0, 1, 0])
        self.assertEqual(metrics["precision"], 0.5)
        self.assertEqual(metrics["recall"], 0.5)
        self.assertEqual(metrics["false_positive_rate"], 0.5)

    def test_model_integrity_tamper_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            artifact = Path(tmp) / "model.joblib"
            artifact.write_bytes(b"clean-model-bytes")
            key = b"model-key"
            sign_model_release(artifact, {"model": "isolation-forest", "model_version": "0.1.0"}, key)
            meta = verify_model_release(artifact, key)
            self.assertEqual(meta["model"], "isolation-forest")

            # Tamper with artifact bytes
            artifact.write_bytes(b"tampered-model-bytes")
            with self.assertRaises(ModelIntegrityError):
                verify_model_release(artifact, key)

    def test_drift_detection_and_rate_limiter(self) -> None:
        baseline = {name: {"mean": 1.0, "std": 0.5} for name in FEATURE_NAMES}
        shifted = [[10.0] * len(FEATURE_NAMES) for _ in range(5)]
        drift = evaluate_feature_drift(baseline, FEATURE_NAMES, shifted, z_threshold=3.0)
        self.assertTrue(drift["drift_detected"])
        self.assertEqual(len(drift["drifted_features"]), len(FEATURE_NAMES))

        limiter = SlidingWindowRateLimiter(max_requests=2, window_seconds=10.0)
        self.assertTrue(limiter.allow("caller-1", now=100.0))
        self.assertTrue(limiter.allow("caller-1", now=101.0))
        self.assertFalse(limiter.allow("caller-1", now=102.0))
        self.assertTrue(limiter.allow("caller-1", now=111.0))


if __name__ == "__main__":
    unittest.main()

