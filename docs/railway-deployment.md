# Deploy AI-NGFW on Railway in front of a Spaceship app

This is a service-by-service deployment guide. It routes public HTTP/HTTPS traffic through an AI-NGFW WAF on Railway to an application hosted on Spaceship.

```text
Browser → Railway app-waf → Spaceship origin
                   ├─────→ private control-plane-api → PostgreSQL
                   └─────→ private llm-analyst (optional)

Admin browser → dashboard → private api-waf → private control-plane-api
```

## 1. Choose the services you need

| Railway service | Needed for | Public? | Dockerfile / source |
| --- | --- | --- | --- |
| `app-waf` | Proxy and protect each Spaceship website | Yes; this is the website's public entry point | `sensors/api-waf/Dockerfile` |
| `postgres` | Persist control-plane accounts, policies, and incidents | No | Railway PostgreSQL service |
| `control-plane-api` | Dashboard API and WAF incident/policy storage | No | `backend/laravel/Dockerfile` |
| `api-waf` | Protect the control-plane API | No; dashboard calls it privately | `sensors/api-waf/Dockerfile` |
| `dashboard` | Admin UI | Only if admins need remote access; restrict it | `frontend/react/Dockerfile` |
| `llm-analyst` | LLM incident analysis and generated denial-page advisory | No | `ai-engine/Dockerfile` |
| `ml-inference` | Optional live flow scoring for control-plane analytics | No | `ai-engine/Dockerfile` |

For the smallest deployment, create `app-waf` only and set `WAF_TELEMETRY_MODE=off`. Add the control-plane services when you want stored incidents and the dashboard. Add `llm-analyst` for generated messages; add `ml-inference` only if you are using a signed model artifact and the control-plane ML feature.

Each protected website needs its own `app-waf` service because each service has one `UPSTREAM_URL`. All services below use the same GitHub repository, the repository root as the build context, and a Dockerfile path specific to that service.

## 2. Confirm that Spaceship can restrict direct origin traffic

Visitors must not be able to bypass Railway and connect straight to the Spaceship origin.

1. In Spaceship, check whether you can allowlist source IPs at the firewall or configure the origin Nginx server block.
2. If your Railway plan provides Static Outbound IPs and Spaceship can allowlist them, enable a static outbound IP on each `app-waf` service and allowlist it at the origin.
3. If you control Nginx but cannot allowlist an IP, use the secret origin-header option in step 9.
4. If you cannot enforce either control, ask Spaceship support whether the origin can be restricted before sending production traffic through the WAF. DNS routing alone does not stop someone from using the origin IP directly.

Railway's current [outbound networking](https://docs.railway.com/networking/outbound-networking) documentation describes static egress availability. Do not move the production DNS record until the origin restriction is in place.

## 3. Create the Railway project and connect the repository

1. Push the project to a private GitHub repository.
2. In Railway, create a project and a `production` environment.
3. Add services from the same GitHub repository. For each code service, open **Settings → Build** and leave the root directory at the repository root.
4. In each code service's **Variables** tab, add `RAILWAY_DOCKERFILE_PATH` with the Dockerfile path shown in that service's section. Add that service's other variables there too. Put secrets in Railway; do not commit them to GitHub or put them in the dashboard's frontend variables.
5. After setting build and variables, deploy the service and check its deployment logs before continuing.

Railway uses `RAILWAY_DOCKERFILE_PATH` for a Dockerfile outside the repository root. Private service names use `<service-name>.railway.internal`; private network requests use `http://` and the service's listen port. See [Railway Dockerfiles](https://docs.railway.com/builds/dockerfiles) and [private networking](https://docs.railway.com/networking/private-networking/how-it-works).

Do not deploy the whole lab Compose stack as one Railway service. It contains packet-capture capabilities, mounts, and networks that are not required for this HTTP reverse-proxy setup.

## 4. Service: PostgreSQL

Create the database first because the Laravel API uses it at startup.

1. On the Railway project canvas, choose **New → Database → PostgreSQL**.
2. Keep it private. Do not add a public domain or TCP proxy.
3. Open the PostgreSQL service's **Variables** tab. Railway provides its connection values there.
4. In the `control-plane-api` service, map the database service's values into Laravel's variable names. Use Railway reference variables so passwords are not copied into the repository:

```text
DB_CONNECTION=pgsql
DB_HOST=${{postgres.PGHOST}}
DB_PORT=${{postgres.PGPORT}}
DB_DATABASE=${{postgres.PGDATABASE}}
DB_USERNAME=${{postgres.PGUSER}}
DB_PASSWORD=${{postgres.PGPASSWORD}}
```

If your Railway database service has a different service name, replace `postgres` in each reference with that name. Railway documents [cross-service variable references](https://docs.railway.com/variables/reference).

## 5. Optional service: ML inference

This service supplies the control plane's flow-scoring endpoint. It is not required for the app-facing WAF to block traffic.

1. Add another service from the same repository and name it `ml-inference`.
2. Set `RAILWAY_DOCKERFILE_PATH=/ai-engine/Dockerfile`; keep the repository root as the build context.
3. Set the start command in **Settings → Deploy** to:

```text
uvicorn serve:get_app --factory --app-dir /app/ai-engine/model-registry --host 0.0.0.0 --port 8001
```

4. Set these private variables:

```text
AI_NGFW_MODEL_ARTIFACT=/app/ai-engine/model-registry/artifacts/isolation-forest-0.1.0.joblib
AI_NGFW_MODEL_HMAC_KEY=<key matching the signed model artifact>
AI_NGFW_INFERENCE_API_KEY=<long random secret>
```

5. Set the service's internal port to `8001`. Do not generate a public domain.
6. In `control-plane-api`, set `AI_NGFW_ML_URL=http://ml-inference.railway.internal:8001` and set `AI_NGFW_INFERENCE_API_KEY` to the same value as this service.
7. Deploy it and verify its private health endpoint from the Railway service logs or a private service connection: `/health`.

The signing key must match the signature on the model artifact. If you do not have a production-signed artifact, skip this service rather than inventing a new signing key for the bundled artifact.

## 6. Optional service: LLM incident analyst

This private service analyzes WAF evidence and supplies the optional generated block-page advisory. It does not make the allow/block decision; the WAF blocks synchronously before requesting an advisory.

1. Add another service from the repository and name it `llm-analyst`.
2. Set `RAILWAY_DOCKERFILE_PATH=/ai-engine/Dockerfile`; keep the repository root as the build context.
3. Set the start command to:

```text
uvicorn api:get_app --factory --app-dir /app/ai-engine/llm-analyst --host 0.0.0.0 --port 8002
```

4. Set these variables:

```text
AI_NGFW_ANALYST_API_KEY=<long random secret>
AI_DEFENSE_SHARED_KEY=<base64 encoding of exactly 32 random bytes>
LLM_API_KEY=<rotated OpenRouter API key>
LLM_ENDPOINT=https://openrouter.ai/api/v1/chat/completions
LLM_MODEL=<provider model identifier>
```

On Windows PowerShell, generate a suitable encryption key with:

```powershell
$keyBytes = New-Object byte[] 32
[Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($keyBytes)
[Convert]::ToBase64String($keyBytes)
```

Copy the printed value into `AI_DEFENSE_SHARED_KEY` on `llm-analyst` and every WAF that calls it. Generate a separate value for `AI_NGFW_ANALYST_API_KEY` and the gateway token.

5. Set the internal port to `8002`; do not generate a public domain.
6. Keep the analyst API key and `AI_DEFENSE_SHARED_KEY` available for the WAF services in steps 7 and 9. Use identical values on each caller and this service.
7. Deploy and check `/health`. If the provider key, model, or account quota fails, WAF enforcement continues and the denial page uses its fallback message.

Rotate the provider key that was previously pasted into chat before using it in production. Set a provider-side spend cap. The denial message is response text for the scanning client; it cannot force an autonomous scanner to stop.

## 7. Service: Laravel control-plane API

1. Add a service from the repository and name it `control-plane-api`.
2. Set `RAILWAY_DOCKERFILE_PATH=/backend/laravel/Dockerfile`; keep the repository root as the build context.
3. Do not generate a public domain. The API is only for the private WAF and dashboard services.
4. Add the PostgreSQL variables from step 4, plus:

```text
APP_ENV=production
APP_DEBUG=false
APP_KEY=<unique Laravel application key>
AI_NGFW_ADMIN_NAME=<admin display name>
AI_NGFW_ADMIN_EMAIL=<admin email>
AI_NGFW_ADMIN_PASSWORD=<unique strong password>
AI_NGFW_GATEWAY_TOKEN=<long random secret>
```

Generate a new `APP_KEY` from the Laravel project with `php artisan key:generate --show` in `backend/laravel`, then copy the output into Railway. Use a new unique value for production; do not reuse the local `.env` key.

5. If using `ml-inference`, set `AI_NGFW_ML_URL=http://ml-inference.railway.internal:8001` and `AI_NGFW_INFERENCE_API_KEY` to its matching key. Otherwise leave `AI_NGFW_ML_URL` unset.
6. If using `llm-analyst` for incident analysis, set `AI_NGFW_ANALYST_URL=http://llm-analyst.railway.internal:8002` and `AI_NGFW_ANALYST_API_KEY` to its matching key.
7. Make `AI_NGFW_GATEWAY_TOKEN` match the `GATEWAY_TOKEN` used by `api-waf` and any `app-waf` that sends telemetry to the control plane.
8. Set the internal port to `8080` and deploy. The container runs migrations and seeds the control-plane database on startup.

Generate a proper Laravel key for `APP_KEY`; do not use the development key from Compose or a key already used by another app. The `AI_NGFW_ADMIN_PASSWORD`, `AI_NGFW_GATEWAY_TOKEN`, and application key must not be committed to the repository.

## 8. Service: WAF in front of the control-plane API (`api-waf`)

This is separate from the public website WAF in step 9. It lets the admin dashboard reach the Laravel API through a WAF.

1. Add a service from the repository and name it `api-waf`.
2. Set `RAILWAY_DOCKERFILE_PATH=/sensors/api-waf/Dockerfile`; keep the repository root as the build context.
3. Set the internal port to `8080`. Do not generate a public domain when only the dashboard uses it.
4. Set:

```text
UPSTREAM_URL=http://control-plane-api.railway.internal:8080
CONTROL_PLANE_URL=http://control-plane-api.railway.internal:8080
GATEWAY_TOKEN=<same value as control-plane-api AI_NGFW_GATEWAY_TOKEN>
WAF_ENFORCE=true
WAF_TELEMETRY_MODE=alerts
```

5. For AI-generated incident analysis, also set `AI_NGFW_ANALYST_URL=http://llm-analyst.railway.internal:8002`, `AI_NGFW_ANALYST_API_KEY`, `AI_DEFENSE_SHARED_KEY`, and `AI_NGFW_AI_ADVISORY_ENABLED=true`. The two keys must match `llm-analyst`.
6. Keep the service private and deploy it.

## 9. Service: public WAF in front of the Spaceship website (`app-waf`)

Create one service per protected website. This is the service whose public domain visitors will use.

1. Add a service from the repository and name it `app-waf` (or a site-specific name such as `shop-waf`).
2. Set `RAILWAY_DOCKERFILE_PATH=/sensors/api-waf/Dockerfile`; keep the repository root as the build context.
3. Set the internal port to `8080` and generate a temporary staging domain for initial checks.
4. Set the origin URL to a hostname that points directly to Spaceship and will remain the WAF's upstream after public DNS changes:

```text
UPSTREAM_URL=https://origin.example.com
UPSTREAM_HOST_HEADER=www.example.com
```

`UPSTREAM_HOST_HEADER` should be the hostname configured for the Spaceship virtual host. If the origin is configured to serve `origin.example.com` directly, use that hostname instead.

5. Add the enforcement, client-IP, and telemetry settings:

```text
WAF_ENFORCE=true
AI_NGFW_TRUST_RAILWAY_EDGE_IP=true
WAF_TELEMETRY_MODE=alerts
```

Only enable `AI_NGFW_TRUST_RAILWAY_EDGE_IP` on a service receiving public HTTP traffic through Railway's edge. For a standalone WAF with no control-plane services, explicitly set `CONTROL_PLANE_URL=` and `WAF_TELEMETRY_MODE=off` so telemetry is not sent to the protected website.

6. If you deployed the control plane, set:

```text
CONTROL_PLANE_URL=http://control-plane-api.railway.internal:8080
GATEWAY_TOKEN=<same value as control-plane-api AI_NGFW_GATEWAY_TOKEN>
```

7. If you deployed `llm-analyst`, also set:

```text
AI_NGFW_ANALYST_URL=http://llm-analyst.railway.internal:8002
AI_NGFW_ANALYST_API_KEY=<same analyst key>
AI_DEFENSE_SHARED_KEY=<same shared encryption key>
AI_NGFW_AI_ADVISORY_ENABLED=true
```

8. If your site accepts uploads larger than 256 KiB, raise `API_WAF_MAX_BODY_BYTES` to the largest request size you need. The proxy currently handles HTTP request/response traffic; verify WebSockets and large streaming upload requirements before cutover.
9. Deploy, then check the WAF's `/health` endpoint on the staging domain. A healthy response should report `"status":"ok"` and `"enforce":true`.

## 10. Prepare the Spaceship origin

Do this before switching the public site domain to Railway. Keep a separate hostname such as `origin.example.com` pointed at Spaceship. The Railway WAF will connect to that hostname; visitors will use `www.example.com` through Railway.

1. In Spaceship, open **Hosting Manager → Manage** for the hosting plan. Get the hosting server IP from the domain's connection details. If your DNS is hosted somewhere other than Spaceship, make these DNS changes at that DNS provider instead.
2. Create `origin.example.com` as an additional domain/subdomain in the hosting account and point it at the same site document root as the current app. Make sure HTTPS has a valid certificate for `origin.example.com`; the WAF's `UPSTREAM_URL` will use HTTPS.
3. In **Advanced DNS Manager → select the domain → DNS records → Custom records**, add an `A` record with host `origin` and the Spaceship server IP. Keep this `origin` record pointing to Spaceship after the production domain is moved to Railway.
4. Add the origin gate below. First decide whether your plan is **Web Hosting/shared hosting** or a **VPS**; the available controls differ.

### Spaceship Web Hosting / cPanel

Spaceship Web Hosting provides a cPanel/File Manager workflow and supports site-level `.htaccess` rules. It may not expose the global Nginx configuration or server firewall controls.

1. Open **Hosting Manager → Manage → Files and Storage → Manage files** for the website.
2. In File Manager **Settings**, enable **Show Hidden Files (dotfiles)** so `.htaccess` is visible.
3. Download a backup copy of the existing `.htaccess` file before editing it. Edit the `.htaccess` in the site's document root; preserve the existing CMS/framework rules.
4. Generate a 64-character hexadecimal secret (for example, `openssl rand -hex 32`). Add this rule before the CMS/framework rewrite rules, replacing the example with your generated secret:

```apache
RewriteEngine On
RewriteCond %{HTTP:X-AI-NGFW-Origin-Key} !^REPLACE_WITH_64_HEX_CHARACTERS$
RewriteRule ^ - [F,L]
```

5. In the `app-waf` service Variables tab, set the same secret:

```text
UPSTREAM_AUTH_HEADER_NAME=X-AI-NGFW-Origin-Key
UPSTREAM_AUTH_HEADER_VALUE=<the same 64-character hexadecimal secret>
```

6. Save the file and test immediately. A direct request to `https://origin.example.com` should receive HTTP 403, while a request through the Railway WAF should reach the site. If the site returns HTTP 500, restore the backup and ask Spaceship support whether the rule is supported for your hosting plan.

This rule gates requests handled by the website's document root. If the site serves content through another virtual host, a CDN, or a separate static-file host, those paths need their own origin restriction.

### Spaceship VPS with Nginx

1. In **VPS Manager → your VM → Virtual Machine access**, open the CLI or SSH into the VM.
2. Edit the Nginx TLS server block for the origin site and add this inside the matching `server { ... }` block, using the same 64-character hexadecimal secret set on Railway:

```nginx
if ($http_x_ai_ngfw_origin_key != "REPLACE_WITH_64_HEX_CHARACTERS") {
    return 403;
}
```

3. Check and reload Nginx:

```sh
sudo nginx -t
sudo systemctl reload nginx
```

4. Test direct access to `https://origin.example.com` (expect 403), then test the staging domain through Railway (expect the app to load).

You can instead allowlist the Railway `app-waf` static outbound IP in the VPS firewall. Keep SSH access available while changing firewall rules so you do not lock yourself out. If neither a header gate nor source-IP restriction is available, direct-origin bypass remains possible.

## 11. Service: admin dashboard

Deploy this after `api-waf` because its Nginx routes API calls to that internal service.

1. Add a service from the repository and name it `dashboard`.
2. Set `RAILWAY_DOCKERFILE_PATH=/frontend/react/Dockerfile`; keep the repository root as the build context.
3. Set:

```text
API_WAF_HOST=api-waf.railway.internal
```

If you named the service differently, use its Railway private hostname. Set the dashboard's internal port to `80`.

4. If only you use the control plane, protect its public domain with a Railway access policy or identity-aware proxy. The control-plane API and `api-waf` should remain private.
5. Deploy and open the dashboard. Confirm the browser can load the UI and the dashboard's API requests succeed through its Nginx proxy.

## 12. DNS and TLS cutover in Spaceship

1. In Railway, open the `app-waf` service → **Settings → Networking → Public Networking → + Custom Domain** and enter a staging hostname such as `waf-test.example.com`. Railway displays the exact CNAME target and TXT name/value to create.
2. In Spaceship, open **Advanced DNS Manager → your domain → DNS records → Custom records**. Add the CNAME for host `waf-test` with Railway's exact target, then add the TXT record with the exact name and value Railway provided. If your domain uses third-party nameservers, add the records at that DNS provider instead.
3. Return to Railway and wait for the custom domain to show as verified and TLS active. Both DNS records are required; the TXT record verifies that you control the domain.
4. Test the staging domain: check a normal page, login, forms, and site-specific paths; then verify a WAF block response. Also test `https://origin.example.com` directly; it must return 403 or be unreachable from an unapproved source.
5. Only after those checks, add the production hostname (for example `www.example.com`) to the `app-waf` service in Railway. Copy Railway's newly displayed CNAME and TXT values into Spaceship DNS. Replace the existing `www` record with Railway's CNAME; do not leave an A/AAAA record at `www` pointing to Spaceship.
6. If you serve the apex/root domain (`example.com`) too, Spaceship supports an ALIAS at the root: in **Custom records**, choose CNAME, set host to `@`, and use Railway's target. Add the exact TXT record Railway provides. Remove/replace the apex A/AAAA records that point directly to Spaceship, while keeping `origin` pointed to Spaceship. Spaceship calls the apex CNAME-like record an ALIAS.
7. Keep email records such as MX, SPF, DKIM, and DMARC. Do not change nameservers just for this move; edit DNS records where the active nameservers are managed.
8. Do not change `UPSTREAM_URL` to the public hostname after it points to Railway. That would make the WAF proxy back to itself.

Follow Railway's [custom domain and TLS steps](https://docs.railway.com/networking/domains/working-with-domains). A public browser cannot connect to Railway private domains; browser API calls must go through the dashboard's Nginx proxy.

## 13. Final checks and operations

1. Visit the production website and confirm normal traffic reaches the Spaceship app through Railway.
2. Make a safe test request that the WAF should block. Confirm the denial response is returned and the event appears in the control plane when telemetry is enabled.
3. If `llm-analyst` is enabled, confirm the advisory endpoint returns generated text. The LLM message is display text in the denial response; it cannot send a separate message to an attacker or make an autonomous scanner obey it.
4. Keep PostgreSQL, `control-plane-api`, `api-waf`, `llm-analyst`, and `ml-inference` private. Expose only `app-waf` and, if needed, the access-restricted dashboard.
5. Set an LLM provider spend limit. WAF blocking is synchronous; LLM advice is rate-limited and asynchronous. Disable `AI_NGFW_AI_ADVISORY_ENABLED` on the WAF service to stop advisory calls while keeping deterministic WAF enforcement active.
6. The current rate limits and cooldowns are in-memory per WAF replica. Multiple Railway replicas do not share them unless a shared store is added.
