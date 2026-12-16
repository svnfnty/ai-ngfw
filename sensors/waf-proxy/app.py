"""Protected Sample Web Application with inline WAF & Passive Scan Telemetry Sensor."""

from __future__ import annotations

import html
import ipaddress
import json
import os
import threading
import urllib.error
import urllib.request
from typing import Any

from fastapi import FastAPI, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse

from inspector import ReconRateTracker, inspect_http_request

CONTROL_PLANE_URL = os.environ.get("CONTROL_PLANE_URL", "http://control-plane-api:8080").rstrip("/")
GATEWAY_TOKEN = os.environ.get("GATEWAY_TOKEN", "ngfw_gw_seeded_lab_token")
WAF_ENFORCE = os.environ.get("WAF_ENFORCE", "true").lower() in {"1", "true", "yes"}
SENSOR_DST_IP = os.environ.get("SENSOR_DST_IP", "172.28.20.10")

DEMO_PRODUCTS = [
    {"sku": "FW-100", "name": "Edge NGFW Appliance", "zone": "Perimeter"},
    {"sku": "SEN-204", "name": "Suricata Deep Packet Probe", "zone": "DMZ"},
    {"sku": "MON-310", "name": "Zero-Trust Telemetry Collector", "zone": "Core"},
]

app = FastAPI(title="AI-NGFW Protected Web App Example", version="1.0.0")
_rate_tracker = ReconRateTracker(threshold=4, window_seconds=30.0)


def _normalize_client_ip(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-for", "").split(",")[0].strip()
    candidate = forwarded or (request.client.host if request.client else "172.28.10.10")
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return "172.28.10.10"


def _ship_event(event: dict[str, Any]) -> None:
    if not CONTROL_PLANE_URL or not GATEWAY_TOKEN:
        return
    url = f"{CONTROL_PLANE_URL}/api/v1/gateway/events/ingest"
    req = urllib.request.Request(
        url=url,
        method="POST",
        headers={
            "Authorization": f"Bearer {GATEWAY_TOKEN}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
        data=json.dumps({"events": [event]}).encode("utf-8"),
    )
    try:
        with urllib.request.urlopen(req, timeout=3.0):
            pass
    except (urllib.error.URLError, TimeoutError, OSError):
        # Fail-secure: inline HTTP inspection continues even when control plane is temporarily unreachable.
        pass


def _ship_async(event: dict[str, Any]) -> None:
    threading.Thread(target=_ship_event, args=(event,), daemon=True).start()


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
    raw_path = request.url.path or "/"
    if raw_path in {"/health", "/favicon.ico"}:
        return await call_next(request)

    raw_target = f"{raw_path}?{request.url.query}" if request.url.query else raw_path
    body_bytes = await request.body()
    body_preview = body_bytes[:4096].decode("utf-8", errors="replace") if body_bytes else ""

    verdict = inspect_http_request(
        method=request.method,
        raw_target=raw_target,
        user_agent=request.headers.get("user-agent", ""),
        client_ip=_normalize_client_ip(request),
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
        sig = html.escape(event["signature"])
        eid = html.escape(event["event_id"])
        status_code = 429 if verdict.get("burst_blocked") else 403
        heading = "429 Too Many Requests — Burst Scan Blocked" if status_code == 429 else "403 Forbidden — Blocked by AI-NGFW WAF Sensor"
        return HTMLResponse(
            status_code=status_code,
            content=(
                "<!doctype html><html><body style='font-family:system-ui;background:#0f172a;color:#f8fafc;padding:40px;'>"
                f"<h1>{heading}</h1>"
                f"<p><strong>Rule:</strong> {sig}</p>"
                f"<p><strong>Event ID:</strong> <code>{eid}</code> (logged to Control Plane &amp; Incident Queue)</p>"
                "<p><a href='/' style='color:#60a5fa;'>Return to NovaCart Portal</a></p>"
                "</body></html>"
            ),
        )

    return await call_next(request)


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

