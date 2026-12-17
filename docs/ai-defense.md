# AI Defense & Resilience Engine (AIDRE)

AIDRE is integrated across all three planes of AI-NGFW to protect both the supervised/unsupervised ML pipeline, the LLM analyst, and the policy distribution path.

## Controls by Threat Category

| Threat Category | Implemented Module | Control Behavior |
|---|---|---|
| Training data poisoning | `ai-defense/dataset-governance/governance.py` | Requires `approved: true`, `approved_by`, finite numeric checks, SHA-256 manifest match, and chronological flow-ID-disjoint splitting |
| Model artifact tampering | `ai-defense/model-integrity/signing.py`, `ai-engine/model-registry/registry.py` | Verifies SHA-256 + HMAC-SHA256 release signature (`*.sig.json`) before `joblib.load` |
| Model drift | `ai-defense/model-monitoring/drift.py` | Tracks per-feature Z-score mean shifts (`z_threshold = 3.0`) on `/drift` |
| Prompt injection & data leakage | `ai-defense/prompt-injection-defense/redaction.py`, `guard.py` | Strips sensitive headers/payloads, redacts tokens/emails, escapes `<untrusted_network_evidence>`, flags injection patterns, and enforces grounded `event_id` validation |
| API & model abuse | `ai-defense/api-abuse-detection/limiter.py`, `api_monitor.py` | `X-API-Key` authentication, sliding-window rate limiting, HTTP method/route conformance, and injection pattern checks |
| Control-plane & policy tampering | `policy-engine/signing/integrity.py`, `policy-engine/rollback/deployer.py` | Canonical SHA-256 + HMAC-SHA256 verification, `nft -c -f` dry-run validation, automatic rollback to `known_good.nft`, and `offline_resilient` gateway sync |
| AI compromise containment | `ai-engine/model-registry/serve.py` (`/admin/disable`), `policy-engine/recommendations/risk_response.py` | Level 4 containment disables compromised AI inference (`503`) while `nftables` continues enforcing trusted baseline policies |

# Encrypted WAF-to-analyst channel

The inline WAF remains the enforcement authority. For severity 2+ alerts, it can send a minimized event asynchronously to the internal LLM analyst over an AES-256-GCM authenticated-encryption envelope. The analyst returns an encrypted advisory; the WAF records only the report severity/model in its logs and never applies the AI recommendation automatically. The blocked page shows the analyst's validated `public_message`, which is prompted to name the detected attack category (for example SQL injection, XSS, SSRF, path traversal, or rate limiting) without exposing paths, signatures, rules, payloads, or identifiers. A missing key, unavailable analyst, rate-limited slot, or full advisory queue does not weaken or delay deterministic WAF enforcement, and a rate-limited/rejected client request receives an immediate category-specific fallback message. If the external LLM provider is rate-limited, unreachable, returns invalid output, or produces a message that is not relevant to the detected rule category, the analyst falls back to the evidence-grounded deterministic local client so the denial-page advisory message still works and remains relevant.

Set `AI_DEFENSE_SHARED_KEY` to a fresh 32-byte key encoded as Base64 in the local `.env` file. Generate one with `openssl rand -base64 32`. The same value must be available to the WAF and analyst containers. The channel uses a fresh random nonce per message, binds the protocol version as authenticated data, rejects stale messages, and rejects replayed message IDs within the analyst process. Rotate the key after either endpoint is compromised. Keep this key out of source control and logs.

This is a machine-to-machine confidentiality and integrity boundary, not a secret prompt language. Any component holding the key can read and create messages. LLM output remains advisory and must never directly change firewall policy.

## Host-header bypass and repeated scans

The API WAF validates `Host` before routing shortcuts, uses the ASGI-routed path for security decisions, fixes the upstream `Host`/`X-Forwarded-Host`, disables its own docs UI, and blocks `/docs`, `/redoc`, and `/openapi.json`. Demo and analyst FastAPI apps also disable their generated docs endpoints. FastAPI/Starlette dependencies are pinned to the patched line.

Repeated high-confidence WAF blocks trigger a per-container cooldown (default: 4 blocked requests in 60 seconds, then 10 minutes, doubling on repeat lockouts up to 1 hour). Unknown-route bursts have a separate cooldown. The API WAF also enforces a per-source global rate limit (default 240 requests/60 s, 120 s block) and a per-source route-bucket limit (default 120 requests/10 s, 60 s block), returning `429` with `Retry-After`. These counters are in-memory and keyed by source IP: they slow a single source but do not stop VPN/IP hopping or coordinate bans across WAF containers. Internet-facing deployments should put the sensors behind a shared edge rate limiter/bot-control service and correlate behavior across IPs; use IP, subnet, and ASN reputation as signals, not as identity.

## Machine-readable stop metadata

Blocked responses carry deterministic, machine-readable stop hints intended for cooperative autonomous clients and AI agents:

- Headers: `X-AI-NGFW-Blocked: true`, `X-AI-NGFW-Directive: cease-requests`, `X-AI-NGFW-Stop: 1`, `X-AI-NGFW-Protocol: ai-ngfw-stop-v1`, `X-AI-NGFW-Policy`, `X-AI-NGFW-Event-ID`, and `Retry-After` on `429`.
- HTML block pages: `meta` tags `ai-ngfw-stop`, `ai-ngfw-directive`, `ai-ngfw-protocol`, `ai-ngfw-policy`, and `ai-ngfw-event-id`, plus a `<link rel="ai-ngfw-policy">`.
- JSON block responses include a `stop` object (`protocol`, `directive`, `scope`, `reason`, `event_id`, `policy_url`, and `retry_after_seconds` on `429`).
- Policy document: `GET /.well-known/ai-ngfw-policy.json` describes the protocol, headers, and fields.

These hints improve observability and cooperation, but they are not an enforcement mechanism: a hostile client can ignore them. WAF blocking, rate limits, cooldowns, origin cloaking, and upstream hardening remain the actual controls.

