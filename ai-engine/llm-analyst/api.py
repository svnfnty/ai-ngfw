"""FastAPI endpoint exposing /analyze for constrained LLM incident investigation."""

from __future__ import annotations

import hmac
import os
import sys
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, status  # type: ignore[import-not-found]
from pydantic import BaseModel, Field  # type: ignore[import-not-found]

_REPO_ROOT = Path(__file__).resolve().parents[2]
for _p in (
    _REPO_ROOT / "ai-engine" / "llm-analyst",
    _REPO_ROOT / "ai-defense" / "api-abuse-detection",
    _REPO_ROOT / "policy-engine" / "recommendations",
):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from analyst import AnalystValidationError, LlmClient, investigate_incident  # noqa: E402
from limiter import SlidingWindowRateLimiter  # noqa: E402
from translator import build_candidate_policy_from_report  # noqa: E402


class AnalyzeIncidentRequest(BaseModel):
    incident_id: str = Field(..., min_length=1, max_length=64)
    events: list[dict[str, Any]] = Field(..., min_length=1, max_length=50)
    include_policy_recommendation: bool = True


def create_analyst_app(
    api_key: str | None = None,
    client: LlmClient | None = None,
    rate_limit_per_min: int = 30,
) -> FastAPI:
    app = FastAPI(title="AI-NGFW LLM Security Analyst", version="0.6.0")
    resolved_api_key = api_key or os.environ.get("AI_NGFW_ANALYST_API_KEY", "dev-lab-analyst-key")
    limiter = SlidingWindowRateLimiter(max_requests=rate_limit_per_min, window_seconds=60.0)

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

    return app


def get_app() -> FastAPI:
    return create_analyst_app()

