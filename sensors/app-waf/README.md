# AI-NGFW App WAF Template

Reusable Compose fragment to put **any internal service** behind the AI-NGFW API WAF
(reverse proxy with Coraza-aligned inspection, ML scoring, and control-plane telemetry).

---

## Quick Start

```bash
# 1. Ensure your app service exists in docker-compose.yml with NO host port:
#    services:
#      my-app:
#        image: my-org/my-app:latest
#        expose: ["8080"]   # internal only

# 2. Launch the WAF in front of it:
APP_WAF_UPSTREAM=http://my-app:8080 \
APP_WAF_HOST_PORT=8085 \
docker compose -f docker-compose.yml -f sensors/app-waf/docker-compose.fragment.yml up -d my-app-waf

# 3. Test:
curl http://127.0.0.1:8085/health              # 200 (WAF health)
curl http://127.0.0.1:8085/your-app-path        # proxied & inspected
curl "http://127.0.0.1:8085/?q=<script>..."     # 403 blocked
```

---

## What You Get

| Feature | Details |
|---------|---------|
| **Inspection** | SQLi, XSS, path traversal, secret leakage, oversized body (413), burst scan (429) |
| **Blocking** | `403` + `X-AI-NGFW-Blocked: true` header on attacks |
| **Telemetry** | Alert events + ML flow scores → control plane (`/api/v1/gateway/events/ingest`, `/api/v1/gateway/ai/predict`) |
| **Fail-open** | Telemetry queue is bounded; WAF never blocks API responses if control plane is slow/down |
| **Identity** | Sensor name = `ai-ngfw-app-waf:<service>`; `dst_ip`/`dst_port` from `API_WAF_DST_*` |
| **No host exposure** | Your app publishes **zero** host ports; only the WAF is reachable on `127.0.0.1:<APP_WAF_HOST_PORT>` |

---

## Environment Variables

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `APP_WAF_UPSTREAM` | **yes** | — | `http://<service>:<port>` inside Compose network |
| `APP_WAF_HOST_PORT` | **yes** | — | Host port (127.0.0.1 only) |
| `CONTROL_PLANE_URL` | no | `http://control-plane-api:8080` | Where telemetry is posted |
| `GATEWAY_TOKEN` | no | from `AI_NGFW_GATEWAY_TOKEN` | Shared secret for gateway auth |
| `WAF_ENFORCE` | no | `true` | `false` = monitor only (log but don't block) |
| `ML_LIVE_ENABLED` | no | `true` | Enable per-request ML anomaly scoring |
| `WAF_TELEMETRY_MODE` | no | `alerts` | `alerts` \| `all` \| `off` |
| `API_WAF_DST_IP` | no | `127.0.0.1` | Sensor `dst_ip` in telemetry |
| `API_WAF_DST_PORT` | no | `8080` | Sensor `dst_port` in telemetry |

---

## Customizing Per App

Create a **named fragment** for each app (avoids port collisions):

```yaml
# sensors/app-waf/my-api.fragment.yml
services:
  my-api-waf:
    extends:
      file: ../app-waf/docker-compose.fragment.yml
      service: my-app-waf
    container_name: ai-ngfw-my-api-waf
    environment:
      UPSTREAM_URL: http://my-api:8000
    ports:
      - "127.0.0.1:8086:8080"
```

Launch:
```bash
docker compose -f docker-compose.yml -f sensors/app-waf/my-api.fragment.yml up -d my-api-waf
```

---

## How It Differs from Protected Subnets

| | **App WAF** | **Protected Subnets** |
|--|-------------|----------------------|
| **Enforcement** | Inline reverse proxy (blocks attacks) | Inventory only (no inline enforcement) |
| **Scope** | Single HTTP service | CIDR + trust zone + gateway link |
| **Telemetry** | Per-request events + ML flows | None (context for policies) |
| **Config** | Compose fragment + env vars | Dashboard UI / `POST /api/v1/networks` |
| **Use case** | Protect a specific API/web app | Document network topology for policy authors |

---

## Emergency Bypass

If the WAF is unhealthy and you need direct access:

```yaml
# Temporary — add to your app service, then `docker compose up -d`
# my-app:
#   ports: ["127.0.0.1:8081:8080"]   # REMOVE after incident
```

---

## Files

```
sensors/app-waf/
├── docker-compose.fragment.yml   # Main fragment (extends via `my-app` dependency)
├── template.env.example          # Environment reference
└── README.md                     # This file
```