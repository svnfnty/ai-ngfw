"""Protected Sample Web Application with inline WAF & Passive Scan Telemetry Sensor."""

from __future__ import annotations

import html
import ipaddress
import json
import math
import os
import queue
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from fastapi import FastAPI, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse

from inspector import LiveFlowTracker, ReconRateTracker, inspect_http_request

CONTROL_PLANE_URL = os.environ.get("CONTROL_PLANE_URL", "http://control-plane-api:8080").rstrip("/")
GATEWAY_TOKEN = os.environ.get("GATEWAY_TOKEN", "")
# Only honor X-Forwarded-For from explicitly configured reverse proxies (comma-separated IPs).
# The demo app is normally exposed directly, so an empty list is the safe default.
TRUSTED_PROXY_HOSTS = frozenset(
    host.strip()
    for host in os.environ.get("AI_NGFW_TRUSTED_PROXY_HOSTS", "").split(",")
    if host.strip()
)
WAF_ENFORCE = os.environ.get("WAF_ENFORCE", "true").lower() in {"1", "true", "yes"}
SENSOR_DST_IP = os.environ.get("SENSOR_DST_IP", "172.28.20.10")
ML_LIVE_ENABLED = os.environ.get("ML_LIVE_ENABLED", "true").lower() in {"1", "true", "yes"}
SENSOR_ML_DST_PORT = int(os.environ.get("SENSOR_ML_DST_PORT", "8090"))
MAX_BODY_BYTES = int(os.environ.get("WAF_MAX_BODY_BYTES", str(256 * 1024)))

DEMO_PRODUCTS = [
    {"sku": "FW-100", "name": "Edge NGFW Appliance", "zone": "Perimeter"},
    {"sku": "SEN-204", "name": "Suricata Deep Packet Probe", "zone": "DMZ"},
    {"sku": "MON-310", "name": "Zero-Trust Telemetry Collector", "zone": "Core"},
]

app = FastAPI(
    title="AI-NGFW Protected Web App Example",
    version="1.0.0",
    openapi_url=None,
    docs_url=None,
    redoc_url=None,
)
_rate_tracker = ReconRateTracker(threshold=4, window_seconds=30.0)
_live_tracker = LiveFlowTracker(window_seconds=60.0)
_ml_queue: "queue.Queue[dict[str, Any]]" = queue.Queue(maxsize=500)
_ml_worker_lock = threading.Lock()
_ml_worker_started = False


def _normalize_client_ip(request: Request) -> str:
    peer = request.client.host if request.client else ""
    forwarded = request.headers.get("x-forwarded-for", "").split(",")[0].strip()
    # Never trust a client-supplied X-Forwarded-For unless the direct TCP peer is
    # an explicitly trusted proxy; otherwise callers could spoof source IPs in
    # rate tracking, telemetry, and ML flow records.
    candidate = forwarded if peer in TRUSTED_PROXY_HOSTS and forwarded else peer
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        try:
            return str(ipaddress.ip_address(peer))
        except ValueError:
            return "172.28.10.10"


_HOST_LABEL_RE = re.compile(r"(?i)^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def _valid_host_authority(value: str) -> bool:
    if not value or len(value) > 255 or value.endswith(":"):
        return False
    if any(ord(char) <= 32 or ord(char) >= 127 or char in "/?#@\\,%" for char in value):
        return False
    try:
        parsed = urllib.parse.urlsplit(f"//{value}")
        hostname = parsed.hostname
        _ = parsed.port
    except ValueError:
        return False
    if not hostname or parsed.path or parsed.query or parsed.fragment or parsed.username is not None:
        return False
    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        labels = hostname.rstrip(".").split(".")
        return bool(labels) and all(len(label) <= 63 and _HOST_LABEL_RE.fullmatch(label) for label in labels)


def _raw_request_target(request: Request) -> str:
    raw_path = request.scope.get("raw_path")
    path = raw_path.decode("latin-1") if isinstance(raw_path, bytes) else str(request.scope.get("path") or "/")
    raw_query = request.scope.get("query_string")
    query = raw_query.decode("latin-1") if isinstance(raw_query, bytes) else ""
    return f"{path}?{query}" if query else path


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
        # Fail-secure: inline HTTP inspection continues even when control plane is temporarily unreachable.
        pass


def _ship_event(event: dict[str, Any]) -> None:
    _post_gateway_json("/api/v1/gateway/events/ingest", {"events": [event]})


def _ship_async(event: dict[str, Any]) -> None:
    threading.Thread(target=_ship_event, args=(event,), daemon=True).start()


def _ml_worker() -> None:
    """Background shipper so live ML scoring never slows down protected HTTP responses."""
    while True:
        flow = _ml_queue.get()
        try:
            _post_gateway_json("/api/v1/gateway/ai/predict", flow)
        finally:
            _ml_queue.task_done()


def _enqueue_live_flow(flow: dict[str, Any]) -> None:
    if not ML_LIVE_ENABLED or not CONTROL_PLANE_URL or not GATEWAY_TOKEN:
        return
    global _ml_worker_started
    if not _ml_worker_started:
        with _ml_worker_lock:
            if not _ml_worker_started:
                threading.Thread(target=_ml_worker, name="live-ml-shipper", daemon=True).start()
                _ml_worker_started = True
    try:
        _ml_queue.put_nowait(flow)
    except queue.Full:
        # Drop newest flow scores under extreme load rather than blocking request handling.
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
    # Approximate a real TCP/HTTP transaction: 3-way handshake + request/response segments + teardown.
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
        "dst_port": SENSOR_ML_DST_PORT,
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
            "sensor_mode": "live_waf_inline",
        },
    }


def _render_portal(query: str = "", message: str = "") -> str:
    q_esc = html.escape(query)
    filtered = [
        p for p in DEMO_PRODUCTS
        if not query or query.lower() in p["name"].lower() or query.lower() in p["sku"].lower()
    ]
    rows = "".join(
        f"<tr><td><code>{html.escape(p['sku'])}</code></td><td>{html.escape(p['name'])}</td><td>{html.escape(p['zone'])}</td></tr>"
        for p in filtered
    ) or "<tr><td colspan='3'>No matching catalog entries.</td></tr>"
    banner = f"<div class='banner'>{html.escape(message)}</div>" if message else ""

    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>NovaCart — Protected Web App Example</title>
  <style>
    body {{ font-family: system-ui, sans-serif; max-width: 860px; margin: 32px auto; padding: 0 16px; background: #0f172a; color: #e2e8f0; }}
    .card {{ background: #1e293b; border: 1px solid #334155; border-radius: 10px; padding: 18px; margin-bottom: 18px; }}
    h1 {{ margin: 0 0 6px; font-size: 20px; }}
    .muted {{ color: #94a3b8; font-size: 13px; }}
    .banner {{ background: #064e3b; border: 1px solid #10b981; padding: 10px 12px; border-radius: 8px; margin-bottom: 16px; font-size: 13px; }}
    input {{ padding: 8px 10px; border-radius: 6px; border: 1px solid #475569; background: #0f172a; color: #f8fafc; }}
    button, a.btn {{ padding: 8px 12px; border-radius: 6px; border: 0; background: #3b82f6; color: white; cursor: pointer; text-decoration: none; font-size: 13px; display: inline-block; }}
    a.warn {{ background: #f59e0b; color: #0f172a; font-weight: 600; }}
    a.danger {{ background: #ef4444; }}
    table {{ width: 100%; border-collapse: collapse; margin-top: 12px; font-size: 13px; }}
    th, td {{ text-align: left; padding: 8px; border-bottom: 1px solid #334155; }}
    .row {{ display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }}
  </style>
</head>
<body>
  <div class="card">
    <h1>NovaCart Portal — AI-NGFW Protected Target</h1>
    <div class="muted">Inspecting every HTTP request inline and shipping threats &amp; passive scans to the AI-NGFW Dashboard.</div>
  </div>
  {banner}
  <div class="card">
    <form class="row" method="get" action="/search">
      <input type="text" name="q" value="{q_esc}" placeholder="Search catalog (e.g. Firewall)..." style="flex:1; min-width:220px;" />
      <button type="submit">Search Catalog</button>
    </form>
    <table>
      <thead><tr><th>SKU</th><th>Asset</th><th>Zone</th></tr></thead>
      <tbody>{rows}</tbody>
    </table>
  </div>
  <div class="card">
    <strong>Quick Attack &amp; Passive Scan Examples (Recorded Live in Dashboard)</strong>
    <p class="muted">Click any link or point curl/scanners at this port (<code>:8090</code>) to generate live telemetry:</p>
    <div class="row">
      <a class="btn" href="/search?q=Suricata">Benign Search (Zeek S1)</a>
      <a class="btn warn" href="/.env">Passive Recon: /.env (S2)</a>
      <a class="btn warn" href="/wp-login.php">Passive Recon: /wp-login.php (S2)</a>
      <a class="btn danger" href="/search?q=1%20OR%201%3D1%20UNION%20SELECT%201,2--">SQL Injection (403 Block + S3)</a>
      <a class="btn danger" href="/search?q=%3Cscript%3Ealert(1)%3C/script%3E">XSS Probe (403 Block + S3)</a>
      <a class="btn danger" href="/../../etc/passwd">Path Traversal (403 Block + S3)</a>
    </div>
  </div>
</body>
</html>"""


@app.middleware("http")
async def waf_inspection_middleware(request: Request, call_next: Any) -> Response:
    raw_path = str(request.scope.get("path") or "/")
    if not _valid_host_authority(request.headers.get("host", "")):
        return JSONResponse(status_code=400, content={"error": "invalid_host_header"})
    if raw_path in {"/health", "/favicon.ico"}:
        return await call_next(request)

    started = time.perf_counter()
    raw_target = _raw_request_target(request)
    declared_length = request.headers.get("content-length", "")
    if declared_length.isdigit() and int(declared_length) > MAX_BODY_BYTES:
        return JSONResponse(status_code=413, content={"error": "Request body exceeds the WAF limit", "limit_bytes": MAX_BODY_BYTES})
    body_bytes = await request.body()
    if len(body_bytes) > MAX_BODY_BYTES:
        return JSONResponse(status_code=413, content={"error": "Request body exceeds the WAF limit", "limit_bytes": MAX_BODY_BYTES})
    body_preview = body_bytes.decode("utf-8", errors="replace") if body_bytes else ""
    client_ip = _normalize_client_ip(request)

    verdict = inspect_http_request(
        method=request.method,
        raw_target=raw_target,
        user_agent=request.headers.get("user-agent", ""),
        client_ip=client_ip,
        body_text=body_preview,
        dst_ip=SENSOR_DST_IP,
        dst_port=8090,
        rate_tracker=_rate_tracker,
    )

    event = verdict["event"]
    # Ship alerts, passive scans, and substantive benign app interactions (/search, /login)
    if verdict["is_alert"] or raw_path in {"/search", "/login"}:
        _ship_async(event)

    if WAF_ENFORCE and verdict["blocked"]:
        status_code = 429 if verdict.get("burst_blocked") else 403
        block_body = {
            "error": "access_denied",
            "code": "AI_NGFW_ACCESS_DENIED",
            "message": "This protected service has blocked your request. Stop automated requests to this service.",
            "status": status_code,
        }
        conn_freq, failed_ratio = _live_tracker.record(client_ip, True)
        _enqueue_live_flow(_build_live_flow(
            event=event,
            request=request,
            raw_target=raw_target,
            body_bytes=body_bytes,
            src_ip=client_ip,
            duration_sec=time.perf_counter() - started,
            status_code=status_code,
            dst_bytes=len(json.dumps(block_body).encode("utf-8")),
            conn_freq_window=conn_freq,
            failed_conn_ratio=failed_ratio,
        ))
        response_headers = {"X-AI-NGFW-Blocked": "true"}
        if status_code == 429:
            response_headers["Retry-After"] = str(int(_rate_tracker.block_seconds))
        return JSONResponse(status_code=status_code, content=block_body, headers=response_headers)

    response = await call_next(request)
    status_code = response.status_code
    failed = bool(verdict["is_alert"] or verdict["is_unknown_path"] or status_code >= 400)
    conn_freq, failed_ratio = _live_tracker.record(client_ip, failed)
    try:
        content_length = int(response.headers.get("content-length", 0) or 0)
    except (TypeError, ValueError):
        content_length = 0
    _enqueue_live_flow(_build_live_flow(
        event=event,
        request=request,
        raw_target=raw_target,
        body_bytes=body_bytes,
        src_ip=client_ip,
        duration_sec=time.perf_counter() - started,
        status_code=status_code,
        dst_bytes=content_length or 2048,
        conn_freq_window=conn_freq,
        failed_conn_ratio=failed_ratio,
    ))
    return response


@app.get("/health")
def health() -> JSONResponse:
    return JSONResponse({"status": "ok", "service": "ai-ngfw-waf-sensor", "enforce": WAF_ENFORCE})


@app.get("/", response_class=HTMLResponse)
def index() -> HTMLResponse:
    return HTMLResponse(_render_portal())


@app.get("/search", response_class=HTMLResponse)
def search(q: str = "") -> HTMLResponse:
    return HTMLResponse(_render_portal(query=q, message=f"Catalog filtered by query: {q}" if q else ""))


@app.post("/login", response_class=HTMLResponse)
def login() -> HTMLResponse:
    return HTMLResponse(_render_portal(message="Demo login attempt processed (protected against injection)."))


@app.api_route("/{full_path:path}", methods=["GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS"])
def fallback(full_path: str) -> Response:
    return JSONResponse(status_code=404, content={"error": "Not found", "path": f"/{full_path}"})

