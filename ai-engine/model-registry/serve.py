"""Versioned FastAPI ML Inference Service with AIDRE auth, rate limit, integrity, and drift."""

from __future__ import annotations

import hmac
import os
import sys
from collections import deque
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, status  # type: ignore[import-not-found]
from pydantic import BaseModel, Field  # type: ignore[import-not-found]

_REPO_ROOT = Path(__file__).resolve().parents[2]
for _p in (
    _REPO_ROOT / "ai-engine" / "feature-extractor",
    _REPO_ROOT / "ai-engine" / "model-registry",
    _REPO_ROOT / "ai-defense" / "model-monitoring",
    _REPO_ROOT / "ai-defense" / "api-abuse-detection",
    _REPO_ROOT / "ai-defense" / "model-integrity",
):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from drift import evaluate_feature_drift  # noqa: E402
from features import FEATURE_NAMES, extract_feature_vector  # noqa: E402
from limiter import SlidingWindowRateLimiter  # noqa: E402
from registry import load_verified_model  # noqa: E402
from signing import ModelIntegrityError  # noqa: E402


class FlowPredictRequest(BaseModel):
    flow_id: str = Field(..., min_length=1, max_length=64)
    duration_sec: float = Field(0.0, ge=0.0, le=86400.0)
    src_packets: float = Field(0.0, ge=0.0)
    dst_packets: float = Field(0.0, ge=0.0)
    src_bytes: float = Field(0.0, ge=0.0)
    dst_bytes: float = Field(0.0, ge=0.0)
    protocol: str = Field("tcp", min_length=1, max_length=16)
    dst_port: int = Field(0, ge=0, le=65535)
    conn_freq_window: float = Field(1.0, ge=0.0)
    failed_conn_ratio: float = Field(0.0, ge=0.0, le=1.0)
    dns_query_count: float = Field(0.0, ge=0.0)
    dns_avg_qname_len: float = Field(0.0, ge=0.0)


def _score_bundle(bundle: dict[str, Any], vec: list[float]) -> tuple[float, str, float | None, str]:
    import numpy as np  # type: ignore[import-not-found]

    arr = np.asarray([vec], dtype=float)
    model_name = str(bundle["model_name"])
    estimator = bundle["estimator"]

    if model_name == "isolation-forest":
        raw = float(-estimator.decision_function(arr)[0])
        bounds = bundle.get("score_bounds") or {"min": -0.3, "max": 0.3}
        span = max(float(bounds["max"]) - float(bounds["min"]), 1e-6)
        norm_score = max(0.0, min(1.0, (raw - float(bounds["min"])) / span))
        pred = int(estimator.predict(arr)[0])
        is_suspicious = pred == -1 or norm_score >= 0.65
        classification = "suspicious" if is_suspicious else "benign"
        action = "alert" if is_suspicious else "allow"
        return round(norm_score, 4), classification, None, action

    pred = int(estimator.predict(arr)[0])
    probs = estimator.predict_proba(arr)[0]
    suspicious_score = float(probs[1]) if len(probs) > 1 else float(pred)
    classification = "suspicious" if pred == 1 else "benign"
    action = "alert" if pred == 1 else "allow"
    # Uncalibrated tree frequency is kept null unless calibrated_confidence=True
    confidence = round(suspicious_score, 4) if bundle.get("calibrated_confidence") else None
    return round(suspicious_score, 4), classification, confidence, action


def create_app(
    artifact_path: Path | None = None,
    signing_key: bytes | None = None,
    api_key: str | None = None,
    admin_api_key: str | None = None,
    rate_limit_per_min: int = 120,
) -> FastAPI:
    app = FastAPI(
        title="AI-NGFW ML Inference Service",
        version="0.5.0",
        openapi_url=None,
        docs_url=None,
        redoc_url=None,
    )

    resolved_artifact = artifact_path or Path(
        os.environ.get("AI_NGFW_MODEL_ARTIFACT", "ai-engine/model-registry/artifacts/isolation-forest-0.1.0.joblib")
    )
    resolved_signing_key = signing_key or os.environ.get("AI_NGFW_MODEL_HMAC_KEY", "dev-lab-model-signing-key").encode("utf-8")
    resolved_api_key = api_key or os.environ.get("AI_NGFW_INFERENCE_API_KEY", "dev-lab-inference-key")
    resolved_admin_key = admin_api_key if admin_api_key is not None else os.environ.get("AI_NGFW_ADMIN_API_KEY", "")

    state: dict[str, Any] = {
        "disabled": os.environ.get("AI_NGFW_AI_DISABLED", "0") == "1",
        "bundle": None,
        "release": None,
        "recent_vectors": deque(maxlen=500),
        "limiter": SlidingWindowRateLimiter(max_requests=rate_limit_per_min, window_seconds=60.0),
    }

    if not state["disabled"]:
        bundle, release = load_verified_model(resolved_artifact, resolved_signing_key)
        state["bundle"] = bundle
        state["release"] = release

    def require_auth(x_api_key: str | None = Header(default=None, alias="X-API-Key")) -> str:
        if not x_api_key or not hmac.compare_digest(x_api_key, resolved_api_key):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or missing API key")
        if not state["limiter"].allow(x_api_key):
            raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail="Rate limit exceeded")
        return x_api_key

    @app.get("/health")
    def health() -> dict[str, Any]:
        bundle = state["bundle"]
        return {
            "status": "disabled" if state["disabled"] else "ready",
            "model": bundle["model_name"] if bundle else None,
            "model_version": bundle["model_version"] if bundle else None,
            "verified": state["release"] is not None,
        }

    @app.post("/predict")
    def predict(req: FlowPredictRequest, _caller: str = Depends(require_auth)) -> dict[str, Any]:
        if state["disabled"] or state["bundle"] is None:
            raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="AI inference disabled")

        bundle = state["bundle"]
        vec = extract_feature_vector(req.model_dump())
        state["recent_vectors"].append(vec)
        score, classification, confidence, action = _score_bundle(bundle, vec)
        return {
            "flow_id": req.flow_id,
            "model": bundle["model_name"],
            "model_version": bundle["model_version"],
            "anomaly_score": score,
            "classification": classification,
            "confidence": confidence,
            "action": action,
        }

    @app.get("/drift")
    def drift(_caller: str = Depends(require_auth)) -> dict[str, Any]:
        bundle = state["bundle"]
        if bundle is None:
            raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="AI inference disabled")
        return evaluate_feature_drift(
            bundle.get("baseline_stats", {}),
            bundle.get("feature_names", FEATURE_NAMES),
            list(state["recent_vectors"]),
        )

    def require_admin_auth(x_api_key: str | None = Header(default=None, alias="X-API-Key")) -> str:
        if not resolved_admin_key:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Admin kill-switch API key is not configured",
            )
        if not x_api_key or not hmac.compare_digest(x_api_key, resolved_admin_key):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or missing admin API key")
        return x_api_key

    @app.post("/admin/disable")
    def disable_ai(_caller: str = Depends(require_admin_auth)) -> dict[str, str]:
        state["disabled"] = True
        return {"status": "disabled"}

    return app


def get_app() -> FastAPI:
    return create_app()

