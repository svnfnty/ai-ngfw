"""In-container Phase 6 ML pipeline & FastAPI inference verification."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient  # type: ignore[import-not-found]

REPO_ROOT = Path(__file__).resolve().parents[2]
for sub in (
    REPO_ROOT / "ai-engine" / "anomaly-detection",
    REPO_ROOT / "ai-engine" / "model-registry",
    REPO_ROOT / "ai-defense" / "model-integrity",
    REPO_ROOT / "datasets" / "preprocessing",
):
    if str(sub) not in sys.path:
        sys.path.insert(0, str(sub))

from generate_benchmark_dataset import build_dataset  # noqa: E402
from pipeline import train_and_evaluate  # noqa: E402
from serve import create_app  # noqa: E402
from signing import ModelIntegrityError  # noqa: E402


class MlPipelineContainerTests(unittest.TestCase):
    def test_train_sign_serve_tamper_and_disable(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            csv_path = root / "flows.csv"
            manifest_path = root / "flows.manifest.json"
            artifacts_dir = root / "artifacts"
            key = b"container-test-key"

            build_dataset(csv_path, manifest_path, total_rows=400, seed=123)
            if_res = train_and_evaluate(
                "isolation-forest", "0.1.0", csv_path, manifest_path, artifacts_dir, key
            )
            rf_res = train_and_evaluate(
                "random-forest", "0.1.0", csv_path, manifest_path, artifacts_dir, key
            )

            self.assertGreater(if_res["evaluation"]["test_metrics"]["f1"], 0.6)
            self.assertGreater(rf_res["evaluation"]["test_metrics"]["f1"], 0.85)

            if_artifact = artifacts_dir / "isolation-forest-0.1.0.joblib"
            app = create_app(
                artifact_path=if_artifact,
                signing_key=key,
                api_key="secret-api-key",
                rate_limit_per_min=5,
            )
            client = TestClient(app)

            # Unauthenticated rejected
            self.assertEqual(client.post("/predict", json={"flow_id": "f1"}).status_code, 401)

            # Authenticated prediction for attack-like flow
            resp = client.post(
                "/predict",
                headers={"X-API-Key": "secret-api-key"},
                json={
                    "flow_id": "flow_10001",
                    "duration_sec": 0.01,
                    "src_packets": 2,
                    "dst_packets": 0,
                    "src_bytes": 120,
                    "dst_bytes": 0,
                    "protocol": "tcp",
                    "dst_port": 44444,
                    "conn_freq_window": 180,
                    "failed_conn_ratio": 0.95,
                },
            )
            self.assertEqual(resp.status_code, 200)
            body = resp.json()
            self.assertEqual(body["model"], "isolation-forest")
            self.assertEqual(body["model_version"], "0.1.0")
            self.assertIsNone(body["confidence"])
            self.assertEqual(body["classification"], "suspicious")

            # Check drift endpoint
            self.assertEqual(client.get("/drift", headers={"X-API-Key": "secret-api-key"}).status_code, 200)

            # Disable AI containment -> /predict returns 503
            self.assertEqual(client.post("/admin/disable", headers={"X-API-Key": "secret-api-key"}).status_code, 200)
            self.assertEqual(
                client.post(
                    "/predict",
                    headers={"X-API-Key": "secret-api-key"},
                    json={"flow_id": "flow_10002", "protocol": "tcp", "dst_port": 80},
                ).status_code,
                503,
            )

            # Tampered artifact refused on startup
            if_artifact.write_bytes(b"corrupted")
            with self.assertRaises(ModelIntegrityError):
                create_app(artifact_path=if_artifact, signing_key=key, api_key="secret-api-key")


if __name__ == "__main__":
    unittest.main()

