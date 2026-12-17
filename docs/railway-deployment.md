# Railway deployment: AI-NGFW in front of Spaceship

This guide deploys the app-facing WAF to Railway and keeps the protected app on Spaceship. The public site must route through the Railway WAF, and the Spaceship origin must reject direct requests that bypass it.

```text
Visitors → Railway app-waf → Spaceship Nginx origin
                         └→ Railway private control plane / analyst / database
```

## Before you start: confirm origin access controls

The WAF must be able to reach the Spaceship origin, while public visitors must not be able to bypass the WAF and reach that origin directly.

1. Check whether your Spaceship account lets you restrict web requests by source IP or configure an Nginx rule for a private request header.
2. Railway Static Outbound IPs are available on its Pro plan. If Spaceship lets you allowlist IPs, enable a static outbound IP on the **app-waf** service, redeploy it, then allowlist that IP at Spaceship.
3. If IP allowlisting is unavailable but you control the origin Nginx configuration, use the private header option below. If neither control is possible on your Spaceship plan, this topology cannot reliably prevent direct-origin bypass; move the app to a host where the origin can be restricted or ask Spaceship support about origin access controls.

Railway's static egress feature and plan requirements are documented at [Outbound Networking](https://docs.railway.com/networking/outbound-networking). Do not point the public domain at Railway until you have a way to lock down the origin.

## 1. Prepare the repository

1. Push the project to a private GitHub repository.
2. In Railway, create a project and a `production` environment.
3. Use the repository root as each service's build context. Select each service's Dockerfile path separately.

Do not deploy the whole lab Compose stack as one service. Railway can import Compose, but some Compose options are unsupported; this project also includes packet-capture services, custom bridge networks, bind mounts, and Linux capabilities that are not needed for the web proxy.

## 2. Create PostgreSQL

1. Add a Railway PostgreSQL service.
2. Keep it private; do not add public networking or a TCP proxy for the database.
3. In the control-plane service, use Railway's PostgreSQL private variables for `DB_HOST`, `DB_PORT`, `DB_DATABASE`, `DB_USERNAME`, and `DB_PASSWORD`.

Railway recommends private networking for service-to-service traffic. Its internal DNS names use `<service-name>.railway.internal`.

## 3. Deploy the control-plane API

Create a service from the same GitHub repository:

- Service name: `control-plane-api`
- Root directory/build context: repository root
- Dockerfile: `backend/laravel/Dockerfile`
- Internal listen port: `8080`; do not assign it a public domain

Set production values for `APP_ENV=production`, `APP_DEBUG=false`, a unique Laravel `APP_KEY`, and a strong `AI_NGFW_ADMIN_PASSWORD`. Set `AI_NGFW_GATEWAY_TOKEN` to a long random secret. Use Railway's PostgreSQL variables for the database settings above.

If you deploy the analyst or ML service, set `AI_NGFW_ANALYST_URL` and `AI_NGFW_ML_URL` to their private Railway URLs, for example `http://llm-analyst.railway.internal:8002` and `http://ml-inference.railway.internal:8001`.

## 4. Deploy the control-plane API WAF and dashboard

Create an internal `api-waf` service from the same repository:

- Dockerfile: `sensors/api-waf/Dockerfile`
- Internal listen port: `8080`; no public domain
- `UPSTREAM_URL=http://control-plane-api.railway.internal:8080`
- `CONTROL_PLANE_URL=http://control-plane-api.railway.internal:8080`
- `GATEWAY_TOKEN` must match `AI_NGFW_GATEWAY_TOKEN` on the control-plane API
- Set analyst service URLs and matching `AI_NGFW_ANALYST_API_KEY` / `AI_DEFENSE_SHARED_KEY` if enabling AI analysis

Then deploy the dashboard:

- Dockerfile: `frontend/react/Dockerfile`
- Target port: `80`
- Set `API_WAF_HOST=api-waf.railway.internal`
- Add a public admin domain only if needed; protect it with account authentication or an access policy

The dashboard's Nginx config now takes `API_WAF_HOST` from the service environment. Local Compose defaults this to `api-waf`; Railway needs the private hostname.

## 5. Deploy the app-facing WAF

Create a **second WAF service**; it has a different upstream from the control-plane WAF:

- Service name: `app-waf`
- Root directory/build context: repository root
- Dockerfile: `sensors/api-waf/Dockerfile`
- Public target port: `8080`
- Set `UPSTREAM_URL=https://origin.example.com`, where `origin.example.com` resolves directly to the Spaceship server
- Set `UPSTREAM_HOST_HEADER=www.example.com` if the Spaceship Nginx virtual host expects the public site hostname; configure that hostname on the same origin site
- Set `CONTROL_PLANE_URL=http://control-plane-api.railway.internal:8080`
- Set `GATEWAY_TOKEN` to the same secret used by the control-plane API
- Set `WAF_ENFORCE=true`
- Set `AI_NGFW_TRUST_RAILWAY_EDGE_IP=true`
- If enabled, set `AI_NGFW_ANALYST_URL=http://llm-analyst.railway.internal:8002`, plus the matching analyst API key and shared encryption key

Railway sets `X-Real-IP` on requests through its public HTTP edge. The WAF uses it only when `AI_NGFW_TRUST_RAILWAY_EDGE_IP=true`; enable that only for this Railway public HTTP service. This keeps cooldowns keyed to the visitor instead of grouping users under Railway's proxy address.

The optional trusted origin header is configured on `app-waf` with:

```text
UPSTREAM_AUTH_HEADER_NAME=X-AI-NGFW-Origin-Key
UPSTREAM_AUTH_HEADER_VALUE=<long random secret>
```

Configure the Spaceship origin Nginx to return 403 unless the request contains that exact header value. Store the value only in Railway's sealed variable and the origin's protected configuration. Prefer source-IP restrictions as well when available. If you cannot change the origin's Nginx rules, this header option cannot be enforced.

The WAF's default maximum request body is 256 KiB. Raise `API_WAF_MAX_BODY_BYTES` on `app-waf` if the site accepts larger uploads. The current proxy is for HTTP request/response traffic; validate any WebSocket or large streaming upload requirements before moving production traffic through it.

## 6. Configure DNS and TLS

1. First assign a staging hostname such as `waf-test.example.com` to `app-waf` in Railway's Networking settings.
2. Copy the exact CNAME and TXT records Railway gives you into the Spaceship DNS manager. Both are required for Railway to verify the custom domain and provision its TLS certificate.
3. Keep `origin.example.com` pointed directly at Spaceship for the WAF's upstream. Do not set `UPSTREAM_URL` to the public hostname after that hostname points to Railway, or the WAF will proxy back to itself.
4. Once staging works and direct-origin access is blocked, assign the production hostname to `app-waf` and update its DNS records to Railway's values. For an apex/root domain, use a DNS provider feature that supports CNAME flattening or an ALIAS record, or serve `www` and redirect the apex.

See [Railway custom domains](https://docs.railway.com/networking/domains/working-with-domains) for the current CNAME/TXT and certificate flow.

## 7. Enable actual LLM-generated block-page messages

On the `llm-analyst` service, set:

```text
LLM_API_KEY=<rotated provider key>
LLM_ENDPOINT=https://openrouter.ai/api/v1/chat/completions
LLM_MODEL=<model name>
AI_NGFW_ANALYST_API_KEY=<shared service API secret>
AI_DEFENSE_SHARED_KEY=<same shared encryption secret used by app-waf>
```

Set the same `AI_NGFW_ANALYST_API_KEY` and `AI_DEFENSE_SHARED_KEY` on `app-waf`. The WAF denies the request immediately; a bounded asynchronous analyst call then returns validated plain text, and the block page fetches only that short message for the same visitor. It does not wait for the LLM, and the LLM cannot change the block decision. By default, each WAF instance sends at most one analyst request per minute and at most one per observed source every five minutes. Rate-limited requests are still blocked and get the fallback warning.

Set `AI_NGFW_AI_ADVISORY_ENABLED=false` on the WAF service as an emergency spend stop; deterministic WAF enforcement remains active. Also set a usage/spend cap with your LLM provider. The in-app budget is per WAF instance, not shared across Railway replicas.

Rotate the OpenRouter key previously pasted into chat before adding it to Railway. Never put provider keys in the React dashboard or repository.

## 8. Cut over and verify

1. Use `waf-test.example.com` to verify normal pages, logins, forms, and any upload routes.
2. Confirm a benign request reaches the Spaceship app through the WAF.
3. Confirm a blocked test request gets the animated denial screen and, when the analyst responds, the AI-generated text.
4. Request the Spaceship origin directly and confirm Nginx/IP restrictions reject it.
5. Only then move the production domain to Railway's WAF service.

Keep the dashboard, database, analyst, and inference services private unless a specific public endpoint is required. The in-memory cooldown and LLM request budget are per WAF instance; multiple Railway replicas need a shared store such as Redis before you can treat blocks or analysis limits as global.
