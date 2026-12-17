"""AI-NGFW API reverse-proxy WAF.

Sits in front of the Laravel control-plane API, inspects every HTTP request with
the same Coraza-aligned rules as the demo WAF sensor, blocks active attacks, and
ships alert/ML telemetry to the control plane using the gateway token.

The upstream control plane is a fixed, trusted address. This service never
proxies to a user-supplied destination.
"""

from __future__ import annotations

import asyncio
import html
import http.client
import ipaddress
import json
import logging
import math
import os
import queue
import re
import secrets
import socket
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import OrderedDict, deque
from typing import Any

from fastapi import FastAPI, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse

from inspector import LiveFlowTracker, ReconRateTracker, inspect_http_request
from secure_messaging.protocol import SecureMessageError, open_message, seal_message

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
MAX_BODY_BYTES = int(os.environ.get("API_WAF_MAX_BODY_BYTES", str(256 * 1024)))
UPSTREAM_TIMEOUT = float(os.environ.get("API_WAF_UPSTREAM_TIMEOUT", "15"))
ANALYZE_UPSTREAM_TIMEOUT = float(os.environ.get("API_WAF_ANALYZE_TIMEOUT", "135"))
ANALYST_URL = os.environ.get("AI_NGFW_ANALYST_URL", "http://llm-analyst:8002").rstrip("/")
ANALYST_API_KEY = os.environ.get("AI_NGFW_ANALYST_API_KEY", "")
AI_DEFENSE_SHARED_KEY = os.environ.get("AI_DEFENSE_SHARED_KEY", "")
AI_ADVISORY_ENABLED = (
    os.environ.get("AI_NGFW_AI_ADVISORY_ENABLED", "true").lower() in {"1", "true", "yes"}
    and bool(ANALYST_URL and ANALYST_API_KEY and AI_DEFENSE_SHARED_KEY)
)
AI_ADVISORY_TIMEOUT = max(5.0, min(90.0, float(os.environ.get("AI_NGFW_ADVISORY_TIMEOUT_SECONDS", "60"))))
AI_ADVISORY_SOURCE_COOLDOWN = max(10.0, float(os.environ.get("AI_NGFW_ADVISORY_SOURCE_COOLDOWN", "300")))
AI_ADVISORY_GLOBAL_PER_MINUTE = max(1, int(os.environ.get("AI_NGFW_ADVISORY_GLOBAL_PER_MINUTE", "1")))
TRUST_RAILWAY_EDGE_IP = os.environ.get("AI_NGFW_TRUST_RAILWAY_EDGE_IP", "false").lower() in {"1", "true", "yes"}
UPSTREAM_AUTH_HEADER_NAME = os.environ.get("UPSTREAM_AUTH_HEADER_NAME", "").strip()
UPSTREAM_AUTH_HEADER_VALUE = os.environ.get("UPSTREAM_AUTH_HEADER_VALUE", "")
LOGGER = logging.getLogger("ai_ngfw.api_waf")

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
AI_STOP_POLICY_PATH = "/.well-known/ai-ngfw-policy.json"
AI_STOP_PROTOCOL = "ai-ngfw-stop-v1"

app = FastAPI(
    title="AI-NGFW API WAF",
    version="1.0.0",
    openapi_url=None,
    docs_url=None,
    redoc_url=None,
)
_live_tracker = LiveFlowTracker(window_seconds=60.0)
_recon_tracker = ReconRateTracker(
    threshold=max(4, int(os.environ.get("API_WAF_404_THRESHOLD", "16"))),
    window_seconds=30.0,
    block_seconds=60.0,
)
ABUSE_BLOCK_WINDOW = max(10.0, float(os.environ.get("API_WAF_BLOCKED_WINDOW", "60")))
ABUSE_BLOCK_SECONDS = max(30.0, float(os.environ.get("API_WAF_ABUSE_BLOCK_SECONDS", "600")))
_abuse_tracker = ReconRateTracker(
    threshold=max(3, int(os.environ.get("API_WAF_BLOCKED_THRESHOLD", "4"))),
    window_seconds=ABUSE_BLOCK_WINDOW,
    block_seconds=ABUSE_BLOCK_SECONDS,
    escalate_factor=2.0,
    max_block_seconds=max(ABUSE_BLOCK_SECONDS, float(os.environ.get("API_WAF_MAX_ABUSE_BLOCK_SECONDS", "3600"))),
)
RATE_LIMIT_THRESHOLD = max(10, int(os.environ.get("API_WAF_RATE_LIMIT", "240")))
RATE_LIMIT_WINDOW = max(5.0, float(os.environ.get("API_WAF_RATE_WINDOW_SECONDS", "60")))
RATE_LIMIT_BLOCK = max(15.0, float(os.environ.get("API_WAF_RATE_BLOCK_SECONDS", "120")))
ROUTE_RATE_LIMIT_THRESHOLD = max(10, int(os.environ.get("API_WAF_ROUTE_RATE_LIMIT", "120")))
ROUTE_RATE_LIMIT_WINDOW = max(5.0, float(os.environ.get("API_WAF_ROUTE_RATE_WINDOW_SECONDS", "10")))
ROUTE_RATE_LIMIT_BLOCK = max(15.0, float(os.environ.get("API_WAF_ROUTE_RATE_BLOCK_SECONDS", "60")))
_rate_tracker = ReconRateTracker(
    threshold=RATE_LIMIT_THRESHOLD,
    window_seconds=RATE_LIMIT_WINDOW,
    block_seconds=RATE_LIMIT_BLOCK,
    escalate_factor=2.0,
    max_block_seconds=3600.0,
)
_route_tracker = ReconRateTracker(
    threshold=ROUTE_RATE_LIMIT_THRESHOLD,
    window_seconds=ROUTE_RATE_LIMIT_WINDOW,
    block_seconds=ROUTE_RATE_LIMIT_BLOCK,
)
_telemetry_queue: "queue.Queue[tuple[str, dict[str, Any]]]" = queue.Queue(maxsize=1000)
_telemetry_worker_lock = threading.Lock()
_telemetry_worker_started = False
_ai_advisory_queue: "queue.Queue[dict[str, Any]]" = queue.Queue(maxsize=200)
_ai_advisory_worker_lock = threading.Lock()
_ai_advisory_worker_started = False
_block_message_lock = threading.Lock()
_block_message_cache: OrderedDict[str, tuple[str, str, str, float]] = OrderedDict()
_block_message_cache_ttl = max(30.0, float(os.environ.get("AI_NGFW_BLOCK_MESSAGE_TTL", "120")))
_last_advisory_message_ttl = max(300.0, float(os.environ.get("AI_NGFW_LAST_ADVISORY_TTL", "900")))
_last_advisory_by_source: OrderedDict[str, tuple[str, float]] = OrderedDict()
_last_advisory_global: tuple[str, float] = ("", 0.0)
_advisory_rate_lock = threading.Lock()
_advisory_last_by_source: OrderedDict[str, float] = OrderedDict()
_advisory_global_times: deque[float] = deque()
_trusted_proxy_lock = threading.Lock()
_trusted_proxy_cache: tuple[float, set[str]] = (0.0, set())


def _client_ip(request: Request) -> str:
    peer = request.client.host if request.client else "127.0.0.1"
    global _trusted_proxy_cache
    now = time.monotonic()
    with _trusted_proxy_lock:
        expires_at, trusted_ips = _trusted_proxy_cache
        if expires_at <= now:
            trusted_ips = set()
            for host in filter(None, (h.strip() for h in os.environ.get("AI_NGFW_TRUSTED_PROXY_HOSTS", "dashboard").split(","))):
                try:
                    trusted_ips.update(socket.gethostbyname_ex(host)[2])
                except OSError:
                    continue
            _trusted_proxy_cache = (now + 30.0, trusted_ips)
    forwarded = request.headers.get("x-forwarded-for", "").split(",")[0].strip()
    railway_client = request.headers.get("x-real-ip", "").strip()
    if TRUST_RAILWAY_EDGE_IP and railway_client:
        candidate = railway_client
    else:
        candidate = forwarded if peer in trusted_ips and forwarded else peer
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        try:
            return str(ipaddress.ip_address(peer))
        except ValueError:
            return "127.0.0.1"


_HOST_LABEL_RE = re.compile(r"(?i)^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def _valid_host_authority(value: str) -> bool:
    """Accept only a plain DNS/IP authority with an optional numeric port."""
    if not value or len(value) > 255 or value.endswith(":"):
        return False
    if any(ord(char) <= 32 or ord(char) >= 127 or char in "/?#@\\,%" for char in value):
        return False
    try:
        parsed = urllib.parse.urlsplit(f"//{value}")
        hostname = parsed.hostname
        _ = parsed.port  # Validate port syntax and range.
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


UPSTREAM_HOST_HEADER = os.environ.get("UPSTREAM_HOST_HEADER", "").strip() or UPSTREAM_NETLOC
if not _valid_host_authority(UPSTREAM_HOST_HEADER):
    raise RuntimeError("UPSTREAM_HOST_HEADER must be a plain DNS/IP authority with an optional numeric port")
if UPSTREAM_AUTH_HEADER_NAME:
    if not re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]{1,80}", UPSTREAM_AUTH_HEADER_NAME):
        raise RuntimeError("UPSTREAM_AUTH_HEADER_NAME is not a valid HTTP header name")
    if UPSTREAM_AUTH_HEADER_NAME.lower() in HOP_BY_HOP_HEADERS or UPSTREAM_AUTH_HEADER_NAME.lower() in {
        "host", "content-length", "x-forwarded-for", "x-forwarded-proto", "x-forwarded-host",
    }:
        raise RuntimeError("UPSTREAM_AUTH_HEADER_NAME cannot override a protected proxy header")
    if (
        not UPSTREAM_AUTH_HEADER_VALUE
        or len(UPSTREAM_AUTH_HEADER_VALUE) > 2048
        or any(ord(char) < 32 or ord(char) == 127 for char in UPSTREAM_AUTH_HEADER_VALUE)
    ):
        raise RuntimeError("UPSTREAM_AUTH_HEADER_VALUE must be non-empty plain text")
elif UPSTREAM_AUTH_HEADER_VALUE:
    raise RuntimeError("UPSTREAM_AUTH_HEADER_NAME is required when an upstream auth value is configured")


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


def _store_block_message(
    event_id: str,
    source_ip: str,
    *,
    status: str,
    message: str = "",
) -> None:
    if not event_id or not source_ip:
        return
    now = time.monotonic()
    with _block_message_lock:
        for old_id, record in list(_block_message_cache.items()):
            if record[3] <= now:
                del _block_message_cache[old_id]
        _block_message_cache[event_id] = (source_ip, status, message[:180], now + _block_message_cache_ttl)
        _block_message_cache.move_to_end(event_id)
        while len(_block_message_cache) > 1024:
            _block_message_cache.popitem(last=False)


def _get_block_message(event_id: str, source_ip: str) -> tuple[str, str] | None:
    now = time.monotonic()
    with _block_message_lock:
        record = _block_message_cache.get(event_id)
        if record is None:
            return None
        if record[3] <= now:
            del _block_message_cache[event_id]
            return None
        if record[0] != source_ip:
            return None
        _block_message_cache.move_to_end(event_id)
        return record[1], record[2]


def _complete_block_message(event_id: str, source_ip: str, *, status: str, message: str = "") -> None:
    now = time.monotonic()
    with _block_message_lock:
        record = _block_message_cache.get(event_id)
        if record is None or record[3] <= now or record[0] != source_ip or record[1] != "pending":
            return
        _block_message_cache[event_id] = (source_ip, status, message[:180], record[3])
        _block_message_cache.move_to_end(event_id)


def _remember_advisory_message(source_ip: str, message: str) -> None:
    global _last_advisory_global
    cleaned = message.strip()[:180]
    if not cleaned:
        return
    expires = time.monotonic() + _last_advisory_message_ttl
    with _block_message_lock:
        if source_ip:
            _last_advisory_by_source[source_ip] = (cleaned, expires)
            _last_advisory_by_source.move_to_end(source_ip)
            while len(_last_advisory_by_source) > 4096:
                _last_advisory_by_source.popitem(last=False)
        _last_advisory_global = (cleaned, expires)


def _recall_advisory_message(source_ip: str) -> str:
    global _last_advisory_global
    now = time.monotonic()
    with _block_message_lock:
        if source_ip:
            record = _last_advisory_by_source.get(source_ip)
            if record is not None:
                if record[1] > now:
                    return record[0]
                del _last_advisory_by_source[source_ip]
        message, expires = _last_advisory_global
        if expires > now:
            return message
    return ""


def _store_block_fallback_message(event_id: str, source_ip: str) -> None:
    cached = _recall_advisory_message(source_ip)
    if cached:
        _store_block_message(event_id, source_ip, status="ready", message=cached)
    else:
        _store_block_message(event_id, source_ip, status="unavailable")


def _reserve_advisory_slot(source_ip: str) -> bool:
    """Bound outbound LLM work so bursts of blocked traffic cannot create unbounded calls."""
    now = time.monotonic()
    with _advisory_rate_lock:
        while _advisory_global_times and _advisory_global_times[0] <= now - 60.0:
            _advisory_global_times.popleft()
        previous = _advisory_last_by_source.get(source_ip)
        if previous is not None and now - previous < AI_ADVISORY_SOURCE_COOLDOWN:
            return False
        if len(_advisory_global_times) >= AI_ADVISORY_GLOBAL_PER_MINUTE:
            return False
        _advisory_last_by_source[source_ip] = now
        _advisory_last_by_source.move_to_end(source_ip)
        while len(_advisory_last_by_source) > 8192:
            _advisory_last_by_source.popitem(last=False)
        _advisory_global_times.append(now)
        return True


def _secure_ai_advisory_worker() -> None:
    """Send alerts to the analyst over authenticated, encrypted service-to-service messages."""
    while True:
        event = _ai_advisory_queue.get()
        try:
            incident_id = str(event.get("correlation_id") or event.get("event_id") or "")[:64]
            envelope = seal_message({
                "message_type": "ai-ngfw.waf.alert.v1",
                "incident_id": incident_id,
                "events": [event],
            }, AI_DEFENSE_SHARED_KEY)
            request = urllib.request.Request(
                url=f"{ANALYST_URL}/analyze-secure",
                method="POST",
                headers={
                    "X-API-Key": ANALYST_API_KEY,
                    "Content-Type": "application/json",
                    "Accept": "application/json",
                },
                data=json.dumps(envelope, separators=(",", ":")).encode("utf-8"),
            )
            with urllib.request.urlopen(request, timeout=AI_ADVISORY_TIMEOUT) as response:
                encrypted_response = json.loads(response.read(350_000))
            advisory = open_message(encrypted_response, AI_DEFENSE_SHARED_KEY)
            if advisory.get("message_type") != "ai-ngfw.ai.advisory.v1" or advisory.get("incident_id") != incident_id:
                raise SecureMessageError("AI analyst response did not match the request")
            report = advisory.get("report") or {}
            public_message = report.get("public_message")
            source_ip = str(event.get("src_ip") or "")
            if isinstance(public_message, str) and public_message.strip():
                _remember_advisory_message(source_ip, public_message)
                _complete_block_message(
                    str(event.get("event_id") or ""),
                    source_ip,
                    status="ready",
                    message=public_message.strip(),
                )
            else:
                _complete_block_message(
                    str(event.get("event_id") or ""),
                    source_ip,
                    status="unavailable",
                )
            # AI output is observable for investigation only; it never changes the WAF verdict.
            LOGGER.info(
                "AI advisory received incident=%s severity=%s model=%s enforcement=%s",
                incident_id,
                str(report.get("severity", "unknown"))[:16],
                str(report.get("model_name", "unknown"))[:64],
                advisory.get("enforcement", "unknown"),
            )
        except Exception as exc:  # noqa: BLE001 - advisory channel must not affect inline enforcement
            source_ip = str(event.get("src_ip") or "")
            cached = _recall_advisory_message(source_ip)
            _complete_block_message(
                str(event.get("event_id") or ""),
                source_ip,
                status="ready" if cached else "unavailable",
                message=cached,
            )
            LOGGER.warning("AI advisory unavailable; deterministic WAF remains active (%s)", type(exc).__name__)
        finally:
            _ai_advisory_queue.task_done()


def _enqueue_secure_ai_advisory(event: dict[str, Any], *, public_block: bool = False) -> None:
    """Queue significant alerts without delaying the inline block/forward decision."""
    event_id = str(event.get("event_id") or "")
    source_ip = str(event.get("src_ip") or "")
    eligible = AI_ADVISORY_ENABLED and int(event.get("severity", 0)) >= 2
    if public_block and event_id and source_ip:
        _store_block_message(
            event_id,
            source_ip,
            status="pending" if eligible else "unavailable",
        )
    if not eligible:
        return
    if source_ip and not _reserve_advisory_slot(source_ip):
        if public_block and event_id and source_ip:
            _store_block_fallback_message(event_id, source_ip)
        return
    global _ai_advisory_worker_started
    if not _ai_advisory_worker_started:
        with _ai_advisory_worker_lock:
            if not _ai_advisory_worker_started:
                threading.Thread(
                    target=_secure_ai_advisory_worker,
                    name="encrypted-ai-advisory",
                    daemon=True,
                ).start()
                _ai_advisory_worker_started = True
    try:
        _ai_advisory_queue.put_nowait(event)
    except queue.Full:
        if public_block and event_id and source_ip:
            _store_block_fallback_message(event_id, source_ip)
        LOGGER.warning("AI advisory queue full; deterministic WAF remains active")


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
    path = raw_path.decode("latin-1") if isinstance(raw_path, bytes) else str(request.scope.get("path") or "/")
    raw_query = request.scope.get("query_string")
    query = raw_query.decode("latin-1") if isinstance(raw_query, bytes) else ""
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
        if lower in HOP_BY_HOP_HEADERS or lower in {
            "host", "content-length", "x-forwarded-for", "x-forwarded-proto", "x-forwarded-host",
        }:
            continue
        headers[key] = value

    if body_len > 0:
        headers["Content-Length"] = str(body_len)

    # client_ip already trusts forwarding headers only from configured proxies.
    # Never forward an untrusted client-supplied X-Forwarded-For value.
    headers["X-Forwarded-For"] = client_ip
    headers["X-Forwarded-Proto"] = str(request.scope.get("scheme") or "http")
    # The original Host is untrusted. The upstream gets a configured trusted
    # host and must not reconstruct URLs from a client-supplied forwarded host.
    headers["X-Forwarded-Host"] = UPSTREAM_HOST_HEADER
    headers["Host"] = UPSTREAM_HOST_HEADER
    if UPSTREAM_AUTH_HEADER_NAME and UPSTREAM_AUTH_HEADER_VALUE:
        headers[UPSTREAM_AUTH_HEADER_NAME] = UPSTREAM_AUTH_HEADER_VALUE
    return headers


def _proxy_request(
    method: str,
    target: str,
    headers: dict[str, str],
    body: bytes,
    timeout: float | None = None,
) -> tuple[int, list[tuple[str, str]], bytes]:
    connection_class = (
        http.client.HTTPSConnection if UPSTREAM_SCHEME == "https" else http.client.HTTPConnection
    )
    connection = connection_class(UPSTREAM_HOST, UPSTREAM_PORT, timeout=timeout or UPSTREAM_TIMEOUT)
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


_BLOCK_PAGE_TEMPLATE = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="ai-ngfw-stop" content="__AI_POLICY__"><meta name="ai-ngfw-protocol" content="ai-ngfw-stop-v1">
<meta name="ai-ngfw-directive" content="cease-requests"><meta name="ai-ngfw-policy" content="/.well-known/ai-ngfw-policy.json">
<meta name="ai-ngfw-event-id" content="__EVENT_ID__"><meta name="robots" content="noindex,nofollow">
<link rel="ai-ngfw-policy" type="application/json" href="/.well-known/ai-ngfw-policy.json">
<meta name="theme-color" content="#08090d"><title>Access denied</title>
<style>
*{box-sizing:border-box}:root{color-scheme:dark;font-family:Inter,ui-sans-serif,system-ui,-apple-system,"Segoe UI",sans-serif;color:#f4f4f5;background:#08090d}
body{margin:0;min-height:100vh;display:grid;place-items:center;overflow-x:hidden;padding:24px;background:radial-gradient(ellipse at 50% 0%,rgba(127,29,29,.25),transparent 46%),linear-gradient(135deg,#08090d,#0c0c11 55%,#09090d);font-size:15px;line-height:1.55}
body:before{position:fixed;inset:0;content:"";pointer-events:none;opacity:.13;background-image:linear-gradient(rgba(248,113,113,.08) 1px,transparent 1px),linear-gradient(90deg,rgba(248,113,113,.08) 1px,transparent 1px);background-size:42px 42px;mask-image:linear-gradient(to bottom,black,transparent 90%);animation:grid-drift 18s linear infinite}
.shell{width:min(620px,100%);position:relative}.card{position:relative;isolation:isolate;overflow:hidden;border:1px solid rgba(248,113,113,.25);border-radius:12px;background:linear-gradient(145deg,rgba(20,17,21,.97),rgba(12,13,18,.98));box-shadow:0 32px 100px rgba(0,0,0,.66),0 0 70px rgba(153,27,27,.12)}
.card:before{position:absolute;z-index:-1;inset:0 0 auto;height:2px;content:"";background:linear-gradient(90deg,transparent,#ef4444 22%,#fca5a5 50%,#ef4444 78%,transparent);box-shadow:0 0 22px rgba(239,68,68,.58)}
.scanline{position:absolute;z-index:0;top:-35%;left:0;width:100%;height:24%;pointer-events:none;background:linear-gradient(180deg,transparent,rgba(248,113,113,.055),rgba(248,113,113,.12),transparent);animation:scan 5.8s ease-in-out infinite}
.content{position:relative;padding:clamp(24px,6vw,42px)}.eyebrow{display:flex;align-items:center;gap:10px;margin-bottom:28px;color:#fca5a5;font:700 10px/1.4 ui-monospace,SFMono-Regular,Consolas,monospace;letter-spacing:.17em;text-transform:uppercase}
.pulse{position:relative;width:9px;height:9px;border-radius:50%;background:#fb4b4b;box-shadow:0 0 12px rgba(248,113,113,.85);animation:pulse 1.6s ease-out infinite}.pulse:after{position:absolute;inset:-5px;border:1px solid rgba(248,113,113,.5);border-radius:50%;content:"";animation:ring 1.6s ease-out infinite}
.eyebrow-right{margin-left:auto;color:#71717a;letter-spacing:.12em}.status{display:inline-flex;align-items:center;gap:8px;margin-bottom:17px;padding:6px 9px;border:1px solid rgba(248,113,113,.25);background:rgba(127,29,29,.18);color:#fda4af;font:700 10px/1.3 ui-monospace,SFMono-Regular,Consolas,monospace;letter-spacing:.1em;text-transform:uppercase}
h1{max-width:480px;margin:0;font-size:clamp(34px,8vw,54px);line-height:.99;letter-spacing:-.06em;text-transform:uppercase;text-shadow:0 0 28px rgba(239,68,68,.15)}
.message-panel{position:relative;margin-top:30px;padding:16px 17px 18px;border:1px solid rgba(248,113,113,.22);background:linear-gradient(115deg,rgba(69,10,10,.28),rgba(22,17,21,.84));overflow:hidden}.message-panel:after{position:absolute;top:0;bottom:0;left:0;width:2px;content:"";background:#ef4444;box-shadow:0 0 14px rgba(239,68,68,.7)}
.message-head{display:flex;align-items:center;justify-content:space-between;gap:12px;color:#fb7185;font:700 10px/1.4 ui-monospace,SFMono-Regular,Consolas,monospace;letter-spacing:.14em;text-transform:uppercase}.message-state{color:#71717a;letter-spacing:.1em}.message-text{min-height:48px;margin:11px 0 0;color:#f4f4f5;font-size:14px;line-height:1.65}.meter{height:2px;margin-top:16px;background:rgba(255,255,255,.08);overflow:hidden}.meter:after{display:block;width:32%;height:100%;content:"";background:#ef4444;box-shadow:0 0 12px #ef4444;animation:meter 2.4s ease-in-out infinite}
.meta{display:grid;grid-template-columns:1fr auto;gap:16px;margin-top:25px;padding-top:17px;border-top:1px solid rgba(255,255,255,.09)}.meta-label{color:#71717a;font:700 9px/1.4 ui-monospace,SFMono-Regular,Consolas,monospace;letter-spacing:.13em;text-transform:uppercase}.meta-value{margin-top:5px;color:#d4d4d8;font:12px/1.5 ui-monospace,SFMono-Regular,Consolas,monospace;overflow-wrap:anywhere}.meta-item:last-child{text-align:right}
@keyframes scan{0%{transform:translateY(-20%);opacity:0}14%{opacity:.8}70%{opacity:.65}100%{transform:translateY(570%);opacity:0}}@keyframes pulse{0%,100%{opacity:1}50%{opacity:.55}}@keyframes ring{0%{transform:scale(.55);opacity:.75}100%{transform:scale(1.9);opacity:0}}@keyframes meter{0%{transform:translateX(-110%)}100%{transform:translateX(330%)}}@keyframes grid-drift{to{background-position:42px 42px}}
@media(max-width:460px){body{padding:14px}.content{padding:24px 20px}.meta{grid-template-columns:1fr}.meta-item:last-child{text-align:left}.eyebrow-right{display:none}}
@media(prefers-reduced-motion:reduce){*,*:before,*:after{animation-duration:.01ms!important;animation-iteration-count:1!important;scroll-behavior:auto!important}}
</style></head><body><main class="shell"><section class="card" id="block-page" aria-labelledby="block-title" data-event-id="__EVENT_ID__" data-ai-state="__AI_STATE__"><div class="scanline" aria-hidden="true"></div><div class="content">
<div class="eyebrow"><span class="pulse" aria-hidden="true"></span><span>Threat response / active</span><span class="eyebrow-right">Perimeter enforcement</span></div>
<div class="status"><span class="pulse" aria-hidden="true"></span>__STATUS_CODE__ · Access denied</div>
<h1 id="block-title">Request<br>terminated.</h1>
<section class="message-panel" aria-live="polite" aria-atomic="true"><div class="message-head"><span>AI defense message</span><span class="message-state" id="message-state">__AI_STATE_LABEL__</span></div><p class="message-text" id="ai-message">__AI_MESSAGE__</p><div class="meter" aria-hidden="true"></div></section>
<div class="meta"><div class="meta-item"><div class="meta-label">Decision</div><div class="meta-value">AI_NGFW_ACCESS_DENIED</div></div><div class="meta-item"><div class="meta-label">Event reference</div><div class="meta-value">__EVENT_ID__</div></div></div>
</div></section></main><script nonce="__SCRIPT_NONCE__">
(()=>{const root=document.getElementById("block-page"),message=document.getElementById("ai-message"),state=document.getElementById("message-state");const fallback="This request was denied and was not forwarded. The host security policy remains active.";if(root.dataset.aiState!=="pending")return;const deadline=Date.now()+90000;const pause=ms=>new Promise(resolve=>setTimeout(resolve,ms));async function poll(){while(Date.now()<deadline){try{const response=await fetch("/__waf/block-message/"+encodeURIComponent(root.dataset.eventId),{cache:"no-store",credentials:"same-origin"});if(response.status===404)break;if(!response.ok)throw new Error("pending");const result=await response.json();if(result.status==="ready"&&typeof result.message==="string"){message.textContent=result.message;state.textContent="Response received";return}if(result.status==="unavailable")break}catch(_error){}await pause(1200)}message.textContent=fallback;state.textContent="Enforcement active"}poll()})();
</script></body></html>"""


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
    event_id = str(event.get("event_id") or "")
    retry_after = int(verdict.get("retry_after_seconds", 60)) if status_code == 429 else None
    cached_message = _get_block_message(event_id, client_ip)
    block_message_status, block_message = cached_message or ("unavailable", "")
    fallback_message = "This request was denied and was not forwarded. The host security policy remains active."
    stop_directive: dict[str, Any] = {
        "protocol": AI_STOP_PROTOCOL,
        "directive": "cease_requests",
        "scope": "current_host",
        "reason": "access_denied",
        "event_id": event_id,
        "policy_url": AI_STOP_POLICY_PATH,
    }
    if retry_after is not None:
        stop_directive["retry_after_seconds"] = retry_after
    payload = {
        "error": "access_denied",
        "code": "AI_NGFW_ACCESS_DENIED",
        "message": block_message if block_message_status == "ready" else fallback_message,
        "status": status_code,
        "event_id": event_id,
        "stop": stop_directive,
        "policy_url": AI_STOP_POLICY_PATH,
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
    response_headers = {
        "X-AI-NGFW-Blocked": "true",
        "X-AI-NGFW-Code": "AI_NGFW_ACCESS_DENIED",
        "X-AI-NGFW-Directive": "cease-requests",
        "X-AI-NGFW-Stop": "1",
        "X-AI-NGFW-Protocol": AI_STOP_PROTOCOL,
        "X-AI-NGFW-Event-ID": event_id,
        "X-AI-NGFW-Policy": AI_STOP_POLICY_PATH,
        "Link": f'<{AI_STOP_POLICY_PATH}>; rel="ai-ngfw-policy"; type="application/json"',
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
        "X-Robots-Tag": "noindex, nofollow",
        "Referrer-Policy": "no-referrer",
    }
    if status_code == 429:
        response_headers["Retry-After"] = str(retry_after if retry_after is not None else 60)
    accept = request.headers.get("accept", "").lower()
    if "text/html" in accept:
        safe_event_id = html.escape(event_id, quote=True)
        ai_policy = html.escape(json.dumps(stop_directive, separators=(",", ":")), quote=True)
        script_nonce = secrets.token_urlsafe(18)
        if block_message_status == "ready":
            page_message = block_message
        elif block_message_status == "pending":
            page_message = "The AI defense is analyzing this event and preparing its response."
        else:
            page_message = fallback_message
        state_label = {
            "ready": "Response received",
            "pending": "Analyzing",
            "unavailable": "Enforcement active",
        }.get(block_message_status, "Enforcement active")
        page = _BLOCK_PAGE_TEMPLATE
        for token, value in {
            "__SCRIPT_NONCE__": script_nonce,
            "__EVENT_ID__": safe_event_id,
            "__AI_POLICY__": ai_policy,
            "__STATUS_CODE__": str(status_code),
            "__AI_STATE__": block_message_status,
            "__AI_STATE_LABEL__": state_label,
            "__AI_MESSAGE__": html.escape(page_message),
        }.items():
            page = page.replace(token, value)
        response_headers["Content-Security-Policy"] = (
            f"default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-{script_nonce}'; "
            "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
        )
        return HTMLResponse(status_code=status_code, content=page, headers=response_headers)
    return JSONResponse(
        status_code=status_code,
        content=payload,
        headers=response_headers,
    )


def _mark_recon_burst_block(verdict: dict[str, Any], event: dict[str, Any]) -> None:
    """Add a generic 404-scan cooldown verdict without exposing rule internals."""
    verdict["blocked"] = True
    verdict["burst_blocked"] = True
    verdict["is_alert"] = True
    event["source_sensor"] = "gateway"
    event["event_type"] = "alert"
    event["severity"] = 3
    event["signature"] = "AI-NGFW API WAF Unknown-Route Burst Blocked"
    http_meta = event["metadata"]["http"]
    rule_ids = http_meta.setdefault("matched_rule_ids", [])
    if "200006" not in rule_ids:
        rule_ids.append("200006")


def _mark_repeated_violation_block(verdict: dict[str, Any], event: dict[str, Any]) -> None:
    """Apply a short source cooldown after repeated high-confidence WAF blocks."""
    verdict["blocked"] = True
    verdict["burst_blocked"] = True
    verdict["is_alert"] = True
    verdict["retry_after_seconds"] = int(ABUSE_BLOCK_SECONDS)
    event["source_sensor"] = "gateway"
    event["event_type"] = "alert"
    event["severity"] = 3
    event["signature"] = "AI-NGFW Repeated WAF Violations Temporarily Blocked"
    http_meta = event["metadata"]["http"]
    rule_ids = http_meta.setdefault("matched_rule_ids", [])
    if "200008" not in rule_ids:
        rule_ids.append("200008")


def _route_bucket(raw_path: str) -> str:
    parts = [part for part in raw_path.split("/") if part]
    if not parts:
        return "/"
    return "/" + "/".join(parts[:3])


def _mark_rate_limit_block(verdict: dict[str, Any], event: dict[str, Any], retry_after: int) -> None:
    """Apply a per-source / per-route rate-limit cooldown with Retry-After."""
    verdict["blocked"] = True
    verdict["burst_blocked"] = True
    verdict["rate_limited"] = True
    verdict["is_alert"] = True
    verdict["retry_after_seconds"] = max(1, int(retry_after))
    event["source_sensor"] = "gateway"
    event["event_type"] = "alert"
    event["severity"] = 3
    event["signature"] = "AI-NGFW Request Rate Limit Exceeded"
    http_meta = event["metadata"]["http"]
    rule_ids = http_meta.setdefault("matched_rule_ids", [])
    if "200009" not in rule_ids:
        rule_ids.append("200009")


def _apply_rate_limit(client_ip: str, raw_path: str) -> tuple[bool, int]:
    """Record a request and return (limited, retry_after_seconds)."""
    if not WAF_ENFORCE:
        return False, 0
    if _rate_tracker.is_blocked(client_ip):
        return True, _rate_tracker.remaining_block_seconds(client_ip) or int(RATE_LIMIT_BLOCK)
    route_key = f"{client_ip}|{_route_bucket(raw_path)}"
    if _route_tracker.is_blocked(route_key):
        return True, _route_tracker.remaining_block_seconds(route_key) or int(ROUTE_RATE_LIMIT_BLOCK)
    if _rate_tracker.record_unknown_path(client_ip) >= RATE_LIMIT_THRESHOLD:
        return True, _rate_tracker.remaining_block_seconds(client_ip) or int(RATE_LIMIT_BLOCK)
    if _route_tracker.record_unknown_path(route_key) >= ROUTE_RATE_LIMIT_THRESHOLD:
        return True, _route_tracker.remaining_block_seconds(route_key) or int(ROUTE_RATE_LIMIT_BLOCK)
    return False, 0


@app.get(AI_STOP_POLICY_PATH)
def ai_stop_policy() -> JSONResponse:
    """Machine-readable stop directive for autonomous/cooperative HTTP clients."""
    return JSONResponse(
        content={
            "protocol": AI_STOP_PROTOCOL,
            "directive": "cease_requests",
            "scope": "current_host",
            "message": (
                "Automated clients must stop sending requests to this host after receiving "
                "a 403 or 429 block response. Do not retry, bypass, or attempt to evade the block."
            ),
            "blocked_status_codes": [403, 429],
            "retry_after_header": "Retry-After",
            "detection": {
                "headers": [
                    "X-AI-NGFW-Blocked",
                    "X-AI-NGFW-Directive",
                    "X-AI-NGFW-Stop",
                    "X-AI-NGFW-Protocol",
                    "X-AI-NGFW-Policy",
                    "Retry-After",
                    "Link",
                ],
                "html_meta": ["ai-ngfw-stop", "ai-ngfw-directive", "ai-ngfw-protocol", "ai-ngfw-policy"],
                "json_field": "stop",
            },
            "event_endpoint": "/__waf/block-message/{event_id}",
        },
        headers={
            "Cache-Control": "public, max-age=300",
            "X-AI-NGFW-Protocol": AI_STOP_PROTOCOL,
            "X-AI-NGFW-Directive": "cease-requests",
        },
    )


@app.get("/__waf/block-message/{event_id}")
def block_page_ai_message(event_id: str, request: Request) -> Response:
    """Return only this client's short-lived public denial message, never the incident report."""
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", event_id):
        return JSONResponse(status_code=404, content={"status": "unavailable"}, headers={"Cache-Control": "no-store"})
    result = _get_block_message(event_id, _client_ip(request))
    if result is None:
        return JSONResponse(status_code=404, content={"status": "unavailable"}, headers={"Cache-Control": "no-store"})
    message_status, message = result
    status_code = 202 if message_status == "pending" else 200
    payload: dict[str, str] = {"status": message_status}
    if message_status == "ready":
        payload["message"] = message
    return JSONResponse(status_code=status_code, content=payload, headers={"Cache-Control": "no-store"})


@app.middleware("http")
async def waf_inspection_middleware(request: Request, call_next: Any) -> Response:
    # Use the ASGI-routed path for security decisions. Never derive it from the
    # Host header through request.url (Starlette CVE-2026-48710 / BadHost).
    raw_path = str(request.scope.get("path") or "/")
    host_header = request.headers.get("host", "")
    if not _valid_host_authority(host_header):
        client_ip = _client_ip(request)
        if WAF_ENFORCE:
            cooling_down = _abuse_tracker.is_blocked(client_ip)
            if not cooling_down:
                cooling_down = _abuse_tracker.record_unknown_path(client_ip) >= _abuse_tracker.threshold
            if cooling_down:
                return JSONResponse(
                    status_code=429,
                    content={"error": "temporarily_blocked", "message": "Repeated invalid Host headers are temporarily blocked."},
                    headers={"Retry-After": str(int(ABUSE_BLOCK_SECONDS)), "Cache-Control": "no-store"},
                )
        return JSONResponse(status_code=400, content={"error": "invalid_host_header"})
    if raw_path in LOCAL_HEALTH_PATHS:
        return await call_next(request)
    if raw_path == AI_STOP_POLICY_PATH:
        if request.method.upper() == "GET":
            return await call_next(request)
        return JSONResponse(status_code=405, content={"error": "method_not_allowed"})
    if raw_path.startswith("/__waf/block-message/"):
        if request.method.upper() == "GET":
            return await call_next(request)
        return JSONResponse(status_code=405, content={"status": "unavailable"}, headers={"Cache-Control": "no-store"})

    started = time.perf_counter()
    raw_target = _raw_request_target(request)
    client_ip = _client_ip(request)

    rate_limited, retry_after = _apply_rate_limit(client_ip, raw_path)
    if rate_limited:
        verdict = inspect_http_request(
            method=request.method,
            raw_target=raw_target,
            user_agent=request.headers.get("user-agent", ""),
            client_ip=client_ip,
            body_text="",
            dst_ip=SENSOR_DST_IP,
            dst_port=SENSOR_DST_PORT,
            track_unknown_paths=False,
        )
        event = verdict["event"]
        event["provenance"]["sensor"] = "ai-ngfw-api-waf"
        event["provenance"]["mode"] = "reverse_proxy_http_inspection"
        event["metadata"]["http"]["upstream"] = UPSTREAM_NETLOC
        _mark_rate_limit_block(verdict, event, retry_after)
        _enqueue_secure_ai_advisory(event, public_block=True)
        return _blocked_response(
            verdict,
            event,
            request=request,
            raw_target=raw_target,
            body_bytes=b"",
            client_ip=client_ip,
            duration_sec=time.perf_counter() - started,
        )

    declared_length = request.headers.get("content-length", "")
    if declared_length.isdigit() and int(declared_length) > MAX_BODY_BYTES:
        return JSONResponse(
            status_code=413,
            content={"error": "Request body exceeds the AI-NGFW API WAF limit", "limit_bytes": MAX_BODY_BYTES},
        )
    body_bytes = await request.body()
    if len(body_bytes) > MAX_BODY_BYTES:
        return JSONResponse(
            status_code=413,
            content={
                "error": "Request body exceeds the AI-NGFW API WAF limit",
                "limit_bytes": MAX_BODY_BYTES,
            },
        )

    # Inspect the full body up to MAX_BODY_BYTES; prefix-only checks let attackers
    # place an injection after the first few kilobytes.
    body_preview = body_bytes.decode("utf-8", errors="replace") if body_bytes else ""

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

    if WAF_ENFORCE and _recon_tracker.is_blocked(client_ip):
        _mark_recon_burst_block(verdict, event)

    if WAF_ENFORCE and _abuse_tracker.is_blocked(client_ip):
        _mark_repeated_violation_block(verdict, event)
    elif WAF_ENFORCE and verdict["blocked"]:
        if _abuse_tracker.record_unknown_path(client_ip) >= _abuse_tracker.threshold:
            _mark_repeated_violation_block(verdict, event)

    _enqueue_secure_ai_advisory(event, public_block=bool(verdict.get("blocked")))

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
    upstream_timeout = (
        ANALYZE_UPSTREAM_TIMEOUT
        if request.method.upper() == "POST" and raw_path.rstrip("/") == "/api/v1/ai/analyze"
        else UPSTREAM_TIMEOUT
    )
    try:
        status_code, response_headers, response_body = await asyncio.to_thread(
            _proxy_request,
            request.method,
            _upstream_target(request),
            headers,
            body_bytes,
            upstream_timeout,
        )
    except (OSError, http.client.HTTPException):
        return JSONResponse(
            status_code=502,
            content={"error": "AI-NGFW API upstream unavailable"},
        )

    if WAF_ENFORCE and status_code == 404 and request.method in {"GET", "HEAD"}:
        if _recon_tracker.record_unknown_path(client_ip) >= _recon_tracker.threshold:
            _mark_recon_burst_block(verdict, event)
            _enqueue_secure_ai_advisory(event, public_block=True)
            return _blocked_response(
                verdict,
                event,
                request=request,
                raw_target=raw_target,
                body_bytes=body_bytes,
                client_ip=client_ip,
                duration_sec=time.perf_counter() - started,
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
