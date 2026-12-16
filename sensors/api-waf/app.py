"""AI-NGFW API reverse-proxy WAF.

Sits in front of the Laravel control-plane API, inspects every HTTP request with
the same Coraza-aligned rules as the demo WAF sensor, blocks active attacks, and
ships alert/ML telemetry to the control plane using the gateway token.

The upstream control plane is a fixed, trusted address. This service never
proxies to a user-supplied destination.
"""

from __future__ import annotations

import asyncio
import http.client
import ipaddress
import json
import math
import os
import queue
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse

from inspector import LiveFlowTracker, inspect_http_request

UPSTREAM_URL = os.environ.get("UPSTREAM_URL", "http://control-plane-api:8080").rstrip("/")
CONTROL_PLANE_URL = os.environ.get("CONTROL_PLANE_URL", UPSTREAM_URL).rstrip("/")
GATEWAY_TOKEN = os.environ.get("GATEWAY_TOKEN", "ngfw_gw_seeded_lab_token")
WAF_ENFORCE = os.environ.get("WAF_ENFORCE", "true").lower() in {"1", "true", "yes"}
ML_LIVE_ENABLED = os.environ.get("ML_LIVE_ENABLED", "true").lower() in {"1", "true", "yes"}
TELEMETRY_MODE = os.environ.get("WAF_TELEMETRY_MODE", "alerts").strip().lower()
if TELEMETRY_MODE not in {"off", "alerts", "all"}:
    TELEMETRY_MODE = "alerts"

SENSOR_DST_IP = os.environ.get("API_WAF_DST_IP", "127.0.0.1")
SENSOR_DST_PORT = int(os.environ.get("API_WAF_DST_PORT", "8080"))
MAX_BODY_BYTES = int(os.environ.get("API_WAF_MAX_BODY_BYTES", str(1024 * 1024)))
UPSTREAM_TIMEOUT = float(os.environ.get("API_WAF_UPSTREAM_TIMEOUT", "15"))

_UPSTREAM = urllib.parse.urlsplit(UPSTREAM_URL)
if _UPSTREAM.scheme not in {"http", "https"} or not _UPSTREAM.hostname:
    raise RuntimeError("UPSTREAM_URL must be an absolute http(s) URL")

UPSTREAM_SCHEME = _UPSTREAM.scheme
UPSTREAM_HOST = _UPSTREAM.hostname
UPSTREAM_PORT = _UPSTREAM.port or (443 if UPSTREAM_SCHEME == "https" else 80)
UPSTREAM_BASE_PATH = _UPSTREAM.path.rstrip("/")
UPSTREAM_NETLOC = _UPSTREAM.netloc

HOP_BY_HOP_HEADERS = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "trailers",
    "transfer-encoding",
    "upgrade",
    "expect",
}

LOCAL_HEALTH_PATHS = {"/health", "/__waf/health"}

app = FastAPI(title="AI-NGFW API WAF", version="1.0.0")
_live_tracker = LiveFlowTracker(window_seconds=60.0)
_telemetry_queue: "queue.Queue[tuple[str, dict[str, Any]]]" = queue.Queue(maxsize=1000)
_telemetry_worker_lock = threading.Lock()
_telemetry_worker_started = False


def _client_ip(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-for", "").split(",")[0].strip()
    candidate = forwarded or (request.client.host if request.client else "127.0.0.1")
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return "127.0.0.1"


def _post_gateway_json(path: str, payload: dict[str, Any]) -> None:
    if not CONTROL_PLANE_URL or not GATEWAY_TOKEN:
        return
    req = urllib.request.Request(
        url=f"{CONTROL_PLANE_URL}{path}",
        method="POST",
        headers={
            "Authorization": f"Bearer {GATEWAY_TOKEN}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
        data=json.dumps(payload).encode("utf-8"),
    )
    try:
        with urllib.request.urlopen(req, timeout=3.0):
            pass
    except (urllib.error.URLError, TimeoutError, OSError):
        # Telemetry is best-effort. The proxy must keep serving the API even
        # when the control plane is briefly unavailable.
        pass


def _telemetry_worker() -> None:
    while True:
        path, payload = _telemetry_queue.get()
        try:
            _post_gateway_json(path, payload)
        finally:
            _telemetry_queue.task_done()


def _enqueue_telemetry(path: str, payload: dict[str, Any]) -> None:
    global _telemetry_worker_started
    if not CONTROL_PLANE_URL or not GATEWAY_TOKEN:
        return
    if not _telemetry_worker_started:
        with _telemetry_worker_lock:
            if not _telemetry_worker_started:
                threading.Thread(
                    target=_telemetry_worker,
                    name="api-waf-telemetry",
                    daemon=True,
                ).start()
                _telemetry_worker_started = True
    try:
        _telemetry_queue.put_nowait((path, payload))
    except queue.Full:
        # Never block API responses because telemetry is backed up.
        pass


def _build_live_flow(
    *,
    event: dict[str, Any],
    request: Request,
    raw_target: str,
    body_bytes: bytes,
    src_ip: str,
    duration_sec: float,
    status_code: int,
    dst_bytes: int,
    conn_freq_window: int,
    failed_conn_ratio: float,
) -> dict[str, Any]:
    http_meta = (event.get("metadata") or {}).get("http") or {}
    path_only = raw_target.split("?", 1)[0] or "/"
    src_bytes = (
        len(body_bytes)
        + len(raw_target.encode("utf-8", errors="ignore"))
        + sum(len(k) + len(v) for k, v in request.headers.items())
        + 16
    )
    dst_bytes = max(1, int(dst_bytes))
    src_packets = 4 + math.ceil(src_bytes / 1460)
    dst_packets = 4 + math.ceil(dst_bytes / 1460)

    return {
        "flow_id": str(event["event_id"])[:64],
        "correlation_id": str(event.get("correlation_id") or "")[:64] or None,
        "duration_sec": round(max(0.5, min(30.0, duration_sec)), 4),
        "src_packets": src_packets,
        "dst_packets": dst_packets,
        "src_bytes": src_bytes,
        "dst_bytes": dst_bytes,
        "protocol": "tcp",
        "dst_port": SENSOR_DST_PORT,
        "conn_freq_window": conn_freq_window,
        "failed_conn_ratio": round(failed_conn_ratio, 4),
        "dns_query_count": 0,
        "dns_avg_qname_len": 0,
        "src_ip": src_ip,
        "dst_ip": SENSOR_DST_IP,
        "flow_meta": {
            "method": request.method,
            "path": path_only[:200],
            "status": status_code,
            "event_type": event.get("event_type"),
            "severity": event.get("severity"),
            "signature": event.get("signature"),
            "matched_rule_ids": http_meta.get("matched_rule_ids", []),
            "sensor_event_id": event.get("event_id"),
            "sensor_mode": "live_api_waf",
            "upstream": UPSTREAM_NETLOC,
        },
    }


def _should_ship_event(verdict: dict[str, Any], status_code: int) -> bool:
    if TELEMETRY_MODE == "off":
        return False
    if TELEMETRY_MODE == "all":
        return True
    return bool(verdict["is_alert"] or verdict["blocked"] or status_code >= 500)


def _should_score_flow(verdict: dict[str, Any], status_code: int) -> bool:
    if not ML_LIVE_ENABLED or TELEMETRY_MODE == "off":
        return False
    if TELEMETRY_MODE == "all":
        return True
    return bool(verdict["is_alert"] or verdict["blocked"] or status_code >= 500)


def _ship_telemetry(
    *,
    verdict: dict[str, Any],
    event: dict[str, Any],
    request: Request,
    raw_target: str,
    body_bytes: bytes,
    src_ip: str,
    duration_sec: float,
    status_code: int,
    dst_bytes: int,
    conn_freq_window: int,
    failed_conn_ratio: float,
) -> None:
    if _should_ship_event(verdict, status_code):
        _enqueue_telemetry("/api/v1/gateway/events/ingest", {"events": [event]})
    if _should_score_flow(verdict, status_code):
        _enqueue_telemetry(
            "/api/v1/gateway/ai/predict",
            _build_live_flow(
                event=event,
                request=request,
                raw_target=raw_target,
                body_bytes=body_bytes,
                src_ip=src_ip,
                duration_sec=duration_sec,
                status_code=status_code,
                dst_bytes=dst_bytes,
                conn_freq_window=conn_freq_window,
                failed_conn_ratio=failed_conn_ratio,
            ),
        )


def _raw_request_target(request: Request) -> str:
    raw_path = request.scope.get("raw_path")
    path = raw_path.decode("latin-1") if isinstance(raw_path, bytes) else request.url.path
    raw_query = request.scope.get("query_string")
    query = raw_query.decode("latin-1") if isinstance(raw_query, bytes) else request.url.query
    return f"{path}?{query}" if query else path


def _upstream_target(request: Request) -> str:
    raw_target = _raw_request_target(request)
    if not UPSTREAM_BASE_PATH:
        return raw_target
    return f"{UPSTREAM_BASE_PATH}{raw_target}"


def _forward_headers(request: Request, body_len: int, client_ip: str) -> dict[str, str]:
    headers: dict[str, str] = {}
    for key, value in request.headers.items():
        lower = key.lower()
        if lower in HOP_BY_HOP_HEADERS or lower in {"host", "content-length"}:
            continue
        headers[key] = value

    if body_len > 0:
        headers["Content-Length"] = str(body_len)

    forwarded_for = request.headers.get("x-forwarded-for", "").strip()
    # Preserve an existing trust chain (set by the dashboard edge proxy) and
    # only synthesize the header when this WAF is the edge itself.
    headers["X-Forwarded-For"] = forwarded_for or client_ip
    headers["X-Forwarded-Proto"] = request.url.scheme
    headers["X-Forwarded-Host"] = request.headers.get("host", "")
    headers["Host"] = UPSTREAM_NETLOC
    return headers


def _proxy_request(
    method: str,
    target: str,
    headers: dict[str, str],
    body: bytes,
) -> tuple[int, list[tuple[str, str]], bytes]:
    connection_class = (
        http.client.HTTPSConnection if UPSTREAM_SCHEME == "https" else http.client.HTTPConnection
    )
    connection = connection_class(UPSTREAM_HOST, UPSTREAM_PORT, timeout=UPSTREAM_TIMEOUT)
    try:
        connection.request(method, target, body=body if body else None, headers=headers)
        response = connection.getresponse()
        payload = response.read()
        return response.status, response.getheaders(), payload
    finally:
        connection.close()


def _response_headers(
    raw_headers: list[tuple[str, str]],
    *,
    method: str,
    status_code: int,
    body_len: int,
) -> dict[str, str]:
    headers: dict[str, str] = {}
    for key, value in raw_headers:
        lower = key.lower()
        if lower in HOP_BY_HOP_HEADERS or lower == "content-length":
            continue
        headers[key] = value

    if method != "HEAD" and status_code not in {204, 304}:
        headers["Content-Length"] = str(body_len)
    return headers


def _blocked_response(
    verdict: dict[str, Any],
    event: dict[str, Any],
    *,
    request: Request,
    raw_target: str,
    body_bytes: bytes,
    client_ip: str,
    duration_sec: float,
) -> JSONResponse:
    status_code = 429 if verdict.get("burst_blocked") else 403
    payload = {
        "error": "Blocked by AI-NGFW API WAF",
        "rule": event.get("signature"),
        "event_id": event.get("event_id"),
    }
    body = json.dumps(payload).encode("utf-8")
    conn_freq, failed_ratio = _live_tracker.record(client_ip, True)
    _ship_telemetry(
        verdict=verdict,
        event=event,
        request=request,
        raw_target=raw_target,
        body_bytes=body_bytes,
        src_ip=client_ip,
        duration_sec=duration_sec,
        status_code=status_code,
        dst_bytes=len(body),
        conn_freq_window=conn_freq,
        failed_conn_ratio=failed_ratio,
    )
    return JSONResponse(
        status_code=status_code,
        content=payload,
        headers={"X-AI-NGFW-Blocked": "true"},
    )


@app.middleware("http")
async def waf_inspection_middleware(request: Request, call_next: Any) -> Response:
    raw_path = request.url.path or "/"
    if raw_path in LOCAL_HEALTH_PATHS:
        return await call_next(request)

    started = time.perf_counter()
    raw_target = _raw_request_target(request)
    body_bytes = await request.body()
    if len(body_bytes) > MAX_BODY_BYTES:
        return JSONResponse(
            status_code=413,
            content={
                "error": "Request body exceeds the AI-NGFW API WAF limit",
                "limit_bytes": MAX_BODY_BYTES,
            },
        )

    body_preview = body_bytes[:4096].decode("utf-8", errors="replace") if body_bytes else ""
    client_ip = _client_ip(request)

    verdict = inspect_http_request(
        method=request.method,
        raw_target=raw_target,
        user_agent=request.headers.get("user-agent", ""),
        client_ip=client_ip,
        body_text=body_preview,
        dst_ip=SENSOR_DST_IP,
        dst_port=SENSOR_DST_PORT,
        track_unknown_paths=False,
    )
    event = verdict["event"]
    event["provenance"]["sensor"] = "ai-ngfw-api-waf"
    event["provenance"]["mode"] = "reverse_proxy_http_inspection"
    event["metadata"]["http"]["upstream"] = UPSTREAM_NETLOC

    if WAF_ENFORCE and verdict["blocked"]:
        return _blocked_response(
            verdict,
            event,
            request=request,
            raw_target=raw_target,
            body_bytes=body_bytes,
            client_ip=client_ip,
            duration_sec=time.perf_counter() - started,
        )

    headers = _forward_headers(request, len(body_bytes), client_ip)
    try:
        status_code, response_headers, response_body = await asyncio.to_thread(
            _proxy_request,
            request.method,
            _upstream_target(request),
            headers,
            body_bytes,
        )
    except (OSError, http.client.HTTPException):
        return JSONResponse(
            status_code=502,
            content={"error": "AI-NGFW API upstream unavailable"},
        )

    failed = bool(verdict["is_alert"] or status_code >= 400)
    conn_freq, failed_ratio = _live_tracker.record(client_ip, failed)
    _ship_telemetry(
        verdict=verdict,
        event=event,
        request=request,
        raw_target=raw_target,
        body_bytes=body_bytes,
        src_ip=client_ip,
        duration_sec=time.perf_counter() - started,
        status_code=status_code,
        dst_bytes=len(response_body) or 2048,
        conn_freq_window=conn_freq,
        failed_conn_ratio=failed_ratio,
    )

    return Response(
        content=response_body,
        status_code=status_code,
        headers=_response_headers(
            response_headers,
            method=request.method,
            status_code=status_code,
            body_len=len(response_body),
        ),
    )


@app.get("/health")
@app.get("/__waf/health")
def health() -> JSONResponse:
    return JSONResponse(
        {
            "status": "ok",
            "service": "ai-ngfw-api-waf",
            "enforce": WAF_ENFORCE,
            "telemetry_mode": TELEMETRY_MODE,
        }
    )


@app.api_route(
    "/{full_path:path}",
    methods=["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"],
)
def fallback(full_path: str) -> JSONResponse:
    return JSONResponse(status_code=404, content={"error": "Not found", "path": f"/{full_path}"})
