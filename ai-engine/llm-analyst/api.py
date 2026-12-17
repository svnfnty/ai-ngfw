"""FastAPI endpoint exposing /analyze for constrained LLM incident investigation."""

from __future__ import annotations

import hmac
import os
import sys
import threading
import time
from pathlib import Path
from typing import Any, Literal

from fastapi import Depends, FastAPI, Header, HTTPException, status  # type: ignore[import-not-found]
from pydantic import BaseModel, Field  # type: ignore[import-not-found]

_REPO_ROOT = Path(__file__).resolve().parents[2]
for _p in (
    _REPO_ROOT / "ai-engine" / "llm-analyst",
    _REPO_ROOT / "ai-defense" / "api-abuse-detection",
    _REPO_ROOT / "ai-defense",
    _REPO_ROOT / "policy-engine" / "recommendations",
):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from analyst import AnalystValidationError, LlmClient, investigate_incident  # noqa: E402
from limiter import SlidingWindowRateLimiter  # noqa: E402
from translator import build_candidate_policy_from_report  # noqa: E402
from secure_messaging.protocol import SecureMessageError, open_message, seal_message  # noqa: E402


class AnalyzeIncidentRequest(BaseModel):
    incident_id: str = Field(..., min_length=1, max_length=64)
    events: list[dict[str, Any]] = Field(..., min_length=1, max_length=50)
    include_policy_recommendation: bool = True


class SecureEnvelope(BaseModel):
    version: Literal[1]
    algorithm: Literal["AES-256-GCM"]
    nonce: str = Field(..., min_length=16, max_length=32)
    ciphertext: str = Field(..., min_length=24, max_length=350_000)


def create_analyst_app(
    api_key: str | None = None,
    shared_key: str | None = None,
    client: LlmClient | None = None,
    rate_limit_per_min: int = 30,
) -> FastAPI:
    app = FastAPI(
        title="AI-NGFW LLM Security Analyst",
        version="0.6.0",
        openapi_url=None,
        docs_url=None,
        redoc_url=None,
    )
    resolved_api_key = api_key or os.environ.get("AI_NGFW_ANALYST_API_KEY", "dev-lab-analyst-key")
    resolved_shared_key = shared_key if shared_key is not None else os.environ.get("AI_DEFENSE_SHARED_KEY", "")
    limiter = SlidingWindowRateLimiter(max_requests=rate_limit_per_min, window_seconds=60.0)
    seen_message_ids: dict[str, float] = {}
    seen_lock = threading.Lock()

    def require_auth(x_api_key: str | None = Header(default=None, alias="X-API-Key")) -> str:
        if not x_api_key or not hmac.compare_digest(x_api_key, resolved_api_key):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or missing API key")
        if not limiter.allow(x_api_key):
            raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail="Rate limit exceeded")
        return x_api_key

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ready", "service": "llm-analyst"}

    @app.post("/analyze")
    def analyze(req: AnalyzeIncidentRequest, _caller: str = Depends(require_auth)) -> dict[str, Any]:
        try:
            report = investigate_incident(req.incident_id, req.events, client=client)
        except AnalystValidationError as exc:
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc

        report_dict = report.to_dict()
        recommendation = None
        if req.include_policy_recommendation and report_dict["recommended_mitigations"]:
            recommendation = build_candidate_policy_from_report(report_dict)

        return {
            "report": report_dict,
            "recommendation": recommendation,
        }

    @app.post("/analyze-secure")
    def analyze_secure(envelope: SecureEnvelope, _caller: str = Depends(require_auth)) -> dict[str, Any]:
        """Accept encrypted WAF evidence and return an encrypted advisory only."""
        if not resolved_shared_key:
            raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="Secure AI channel is not configured")
        try:
            message = open_message(envelope.model_dump(), resolved_shared_key)
        except SecureMessageError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid secure AI message") from exc
        if message.get("message_type") != "ai-ngfw.waf.alert.v1":
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Unsupported secure AI message type")
        incident_id = message.get("incident_id")
        events = message.get("events")
        if not isinstance(incident_id, str) or not incident_id or not isinstance(events, list) or not 1 <= len(events) <= 20:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid secure AI evidence")
        message_id = message["message_id"]
        now = time.monotonic()
        with seen_lock:
            for old_id, expiry in list(seen_message_ids.items()):
                if expiry <= now:
                    del seen_message_ids[old_id]
            if message_id in seen_message_ids:
                raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Secure AI message was already processed")
            seen_message_ids[message_id] = now + 300
        try:
            report = investigate_incident(incident_id, events, client=client).to_dict()
        except AnalystValidationError as exc:
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="AI analyst rejected the supplied evidence") from exc
        recommendation = build_candidate_policy_from_report(report) if report["recommended_mitigations"] else None
        response = {
            "message_type": "ai-ngfw.ai.advisory.v1",
            "incident_id": incident_id,
            "report": report,
            "recommendation": recommendation,
            "enforcement": "advisory_only",
        }
        return seal_message(response, resolved_shared_key)

    return app


def get_app() -> FastAPI:
    return create_analyst_app()

