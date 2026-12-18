<div align="center">

# AI-NGFW — AI-Assisted Next-Generation Firewall

**Deterministic enforcement for web apps, APIs, servers, and network segments — with AI that investigates, advises, and never pulls the trigger.**

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)
[![Status: Research Prototype](https://img.shields.io/badge/Status-Research%20Prototype-orange.svg)](#scope-and-limitations)
[![Docker Compose](https://img.shields.io/badge/Docker-Compose%20v2-2496ED.svg?logo=docker&logoColor=white)](#run-the-local-demo)
[![Python](https://img.shields.io/badge/Python-3.12-3776AB.svg?logo=python&logoColor=white)](#architecture)
[![Laravel](https://img.shields.io/badge/Laravel-PHP%20API-FF2D20.svg?logo=laravel&logoColor=white)](#architecture)
[![React](https://img.shields.io/badge/React%2019%20%2B%20Vite-Operator%20Dashboard-61DAFB.svg?logo=react&logoColor=black)](#run-the-local-demo)

[Quick start](#run-the-local-demo) · [What it protects](#what-it-can-protect) · [Why it is different](#why-ai-ngfw-is-different-from-other-firewalls) · [AI-driven attacks](#how-it-stops-ai-driven-and-automated-attacks) · [Architecture](#architecture) · [Results](#benchmarks-and-results) · [Docs](#documentation)

</div>

> **Project status:** Research prototype and isolated lab. It is not a certified or turnkey production security service. Validate every component against your environment before deployment.

## What it does

AI-NGFW is a hybrid next-generation firewall that combines four layers in one runnable stack:

- **An inline reverse-proxy WAF** that inspects HTTP requests to web apps and APIs, blocks known attack patterns, rate-limits abusive clients, and forwards only allowed traffic to the origin.
- **A Linux network gateway** that enforces validated, signed `nftables` policies for servers and subnets whose traffic is routed through it.
- **A shared control plane** (Laravel API + React dashboard + PostgreSQL, itself protected behind an API WAF) that collects telemetry, correlates incidents, manages gateway nodes, and controls policy approval, signing, deployment, and rollback.
- **An AI intelligence layer** where ML models score flow features and a constrained LLM analyst drafts incident summaries over redacted evidence — plus **AIDRE**, a set of defenses that protects the AI/ML pipeline itself from poisoning, tampering, drift, prompt injection, and abuse.

The core rule is simple: **enforcement is deterministic; AI is an investigator, not an operator.** A blocked request never waits on a model, and an AI recommendation never becomes a firewall rule without human approval.

## Why AI-NGFW is different from other firewalls

Traditional firewalls rely on static rules or signatures and leave investigations to human analysts. "AI firewalls" often put a model in the blocking path, which makes the firewall only as reliable and trustworthy as the model. AI-NGFW takes a third path:

| Dimension | Typical firewall | AI-in-the-loop firewall | AI-NGFW |
| --- | --- | --- | --- |
| **Who makes the allow/block decision?** | Static rules, signatures, ACLs | A model or LLM may influence or trigger blocking | Deterministic WAF rules, validated policies, and `nftables`; AI never sits in the blocking path |
| **Behavior when AI or the control plane is down** | Still enforces local rules | Detection or enforcement may degrade | WAF keeps inspecting inline; gateway keeps enforcing its last known-good signed policy and queues telemetry |
| **How policy changes happen** | Manual rules on each device | AI may auto-apply mitigations | AI drafts recommendations only; a human approves, and the policy is schema-validated, SHA-256/HMAC-signed, dry-run with `nft -c -f`, then applied with automatic rollback |
| **Is the AI pipeline itself defended?** | Not applicable | Rarely treated as attack surface | **AIDRE** adds dataset governance, model signing, drift monitoring, prompt-injection defenses, rate limits, encrypted analyst channel, and Level 4 AI-compromise containment |
| **How is untrusted evidence handled?** | Logs stored for review | Raw logs or packets often sent to a model | Evidence is bounded, redacted, delimiter-escaped, treated as untrusted input, output is schema- and evidence-grounding validated, and AI output is auditable |
| **Can you audit and reverse every change?** | Limited on distributed devices | Often opaque model decisions | Approved, signed, and audited policy lifecycle with one-command rollback to `known_good.nft` |
| **Is it reproducible and inspectable?** | Vendor appliance | Varies | Full three-plane lab you can run with Docker Compose, with tests, benchmarks, and documented limitations |

In short, AI-NGFW is unique because it treats **both the network and the AI as security boundaries**: it uses AI to speed up investigation and response, while deliberately preventing AI from becoming a single point of compromise or a source of unauthorized policy changes.

## What it can protect

| Target | Protection mechanism | What you get |
| --- | --- | --- |
| **Web applications and HTTP(S) APIs** | Inline App WAF / API WAF reverse proxy (`sensors/api-waf`, `sensors/app-waf`) | Inspection of requests for SQLi, XSS, path traversal, command injection, SSTI, SSRF, XXE, Log4Shell/JNDI, NoSQLi, open redirect, unsafe deserialization, GraphQL introspection, CRLF/header injection, scanner user-agents, sensitive recon paths, and API documentation probes; request-size limits; burst and rate-limit blocks; telemetry and advisory analysis |
| **Servers, VMs, and subnets** | Linux gateway with `nftables` policy and a local sync agent (`gateway/`) | Forwarded traffic is allowed or blocked by validated, signed policy; the gateway stays enforcing its last known-good policy through control-plane or AI outages |
| **The control-plane API itself** | API WAF in front of Laravel (`sensors/api-waf`) | Laravel is not published on a host port; every operator/API request is inspected first, and attack telemetry flows back into the control plane |
| **AI/ML services and the analyst pipeline** | AIDRE (`ai-defense/`, `policy-engine/`, `ai-engine/model-registry/`) | Dataset governance, model integrity verification, drift monitoring, prompt-injection and leakage defenses, API abuse limits, encrypted WAF-to-analyst messaging, and AI disablement while deterministic firewall rules keep enforcing |
| **Existing network equipment** | Routers, switches, or firewalls route protected traffic through the AI-NGFW gateway, or mirror traffic to Suricata/Zeek sensors | Network evidence can be collected without replacing existing gear; enforcement applies only where traffic is routed through the gateway or observed by an integrated sensor |

**What it does not protect:** AI-NGFW is not an endpoint agent on each host, does not inspect encrypted HTTPS without TLS termination at the WAF or a trusted edge, cannot stop traffic that reaches an origin directly around the WAF, and does not automatically configure every router, switch, or appliance. See [Scope and limitations](#scope-and-limitations).

## How it protects your web applications

Place the WAF inline between visitors/API clients and your app, and keep the app off public ports so the only path to it is through the WAF.

```mermaid
flowchart LR
    Client[Visitors and API clients] -->|HTTP or HTTPS| TLS[TLS termination for HTTPS]
    TLS -->|Inspectable HTTP request| WAF[AI-NGFW App WAF]
    WAF -->|Allowed request| App[Your web app or API]
    WAF -->|Denied request| Block[403 / 429 response]
    WAF -. async security events and ML flow scores .-> CP[Shared control plane]
    CP --> Incidents[Correlated incidents]
    Incidents --> Analysis[ML signals and optional LLM advisory]
    Analysis --> Review[Operator review and approval]
    Review --> Policy[Validated, signed policy]
    Policy --> Gateway[Gateway agent and nftables]

    classDef waf fill:#e0f2fe,stroke:#0284c7,color:#0c4a6e
    classDef deny fill:#fee2e2,stroke:#dc2626,color:#7f1d1d
    classDef ai fill:#fef3c7,stroke:#d97706,color:#78350f
    class WAF waf
    class Block deny
    class Analysis ai
```

1. **Terminate TLS before inspection.** HTTP is inspected directly. For HTTPS, terminate TLS at the WAF or at a trusted edge/load balancer in front of it so the decrypted request reaches the WAF. A TLS-passthrough path is not inspected at the HTTP layer.
2. **Inspect deterministically on every request.** The WAF decodes nested URL/HTML/JSON escapes, normalizes text, and applies Coraza-aligned active-threat signatures plus passive-scan and policy rules. It validates the `Host` header, restricts requests to a bounded body size (`413` when exceeded), and blocks known reconnaissance paths and API documentation endpoints.
3. **Block or allow locally.** Attack requests receive a `403` with a denial message; burst scans and rate-limit violations receive a `429` with `Retry-After`. Per-source and per-route sliding windows apply temporary cooldowns that escalate on repeated lockouts. Allowed requests are proxied to the fixed trusted upstream. A malicious request never waits on a model or the control plane.
4. **Tell cooperative clients to stop.** Blocked responses include machine-readable stop hints (`X-AI-NGFW-*` headers, HTML `meta` tags, JSON `stop` objects, and `/.well-known/ai-ngfw-policy.json`). These help observability and cooperative automation, but they are not an enforcement control — blocking and rate limits are.
5. **Ship evidence asynchronously.** Alerts, passive scans, and (by configuration) substantive requests are queued and sent to the control plane with ML flow features. Telemetry is best-effort and bounded: if the control plane or analyst is slow or offline, request handling and deterministic blocking continue unaffected.
6. **Investigate and recommend.** The control plane correlates events into incidents. ML anomaly scores are advisory signals. At severity 2+, the WAF can send minimized evidence to the constrained LLM analyst over an AES-256-GCM authenticated-encrypted channel; the returned report is validated and shown to an operator. It never changes WAF behavior automatically.
7. **Protect one app per WAF instance.** The current WAF proxies to one trusted `UPSTREAM_URL`. Run one WAF instance per app and point all instances at the same control plane. The included NovaCart and TaskManager demos use this pattern.
8. **Use monitor mode when rolling out.** Set `WAF_ENFORCE=false` to log without blocking while tuning rules, then switch to enforcing mode.

## How it stops AI-driven and automated attacks

AI-driven attackers and autonomous agents have no special entrance: they send HTTP requests, probe paths, and retry at machine speed. AI-NGFW stops them with deterministic controls on the actual traffic and separately hardens its own AI layer so it cannot be turned into an attack tool.

### 1. Block the behavior, not the claimed identity

An LLM agent, a script, or a human using a scanner all get the same verdict on the same request — the WAF does not trust a User-Agent or an agent's stated intent.

- **Payload inspection:** requests are decoded through nested URL/HTML/JSON escaping and SQL-comment normalization before signatures run, blocking SQLi, XSS, path traversal, command injection, SSTI, SSRF, XXE, Log4Shell/JNDI, NoSQLi, open redirects, unsafe deserialization, GraphQL introspection, and CRLF/header injection — even when the payload is obfuscated or split with comments.
- **Reconnaissance and automation controls:** known scanner user-agents, sensitive recon paths (such as `/.env`, `/.git`, `/.aws/credentials`, backups, admin panels), and API documentation endpoints are blocked. API docs UIs are disabled on the WAF and protected apps.
- **Throttling at machine speed:** requests exceeding the body limit get `413`. Per-source/global rate limits and per-route limits return `429` with `Retry-After`. Repeated WAF blocks trigger escalating per-source cooldowns (default: 4 blocks in 60 seconds → 10-minute cooldown, doubling on repeat lockouts up to 1 hour). Unknown-route bursts and repeated invalid `Host` headers get their own cooldowns.
- **Hard boundary:** blocked requests are never forwarded to the origin. WAF inspection, rate limits, and cooldowns stay active even if the control plane, ML engine, or LLM analyst is slow, offline, or compromised. The AI is never asked to approve a block.
- **Evidence for investigation:** blocked and flagged flows are scored by ML in the background and correlated into incidents for operator review. ML anomaly scores are advisory signals and do not drive blocking.

### 2. Harden the AI layer against injection and compromise

Attackers also target the firewall's own AI through indirect prompt injection in attacker-controlled fields (HTTP headers, URLs, DNS names, TLS SNI, payload previews) and through API probing. AIDRE defends that boundary:

- **Untrusted evidence is minimized and contained:** incident evidence is capped (up to 25 events, 320 characters per field), stripped of secrets, tokens, emails, and raw payloads, then escaped inside `<untrusted_network_evidence>` delimiters. Injection indicators are recorded rather than obeyed.
- **The LLM has no authority:** the analyst has no shell, SQL, or `nftables` execution tools. Its output must be valid JSON matching a schema, every cited `event_id` must exist in the supplied evidence, and mitigation drafts are restricted to `drop`, `reject`, or `rate_limit` with bounded CIDR scope and TTL. Bypass attempts such as `"action": "accept"`, broad `0.0.0.0/0` blocks, shell commands, and non-JSON output are rejected. Public denial copy is validated against the detected attack category and falls back to deterministic category-specific text.
- **Model and API abuse defenses:** ML and analyst APIs require authentication keys, enforce sliding-window rate limits, check HTTP method/route conformance, and screen for injection patterns. Models are signature-verified (SHA-256 + HMAC-SHA256) before loading, datasets require approval and manifest hashes, and drift monitoring tracks feature shifts.
- **Compromise containment:** if AI compromise is suspected, Level 4 response disables compromised inference (`503`) while `nftables` keeps enforcing trusted baseline policies. The WAF-to-analyst channel uses AES-256-GCM authenticated encryption with fresh nonces, replay/stale-message rejection, and key rotation after compromise.
- **Verified by adversarial tests:** the prompt-injection suite rejects **100% of simulated compromised outputs** (`tests/adversarial/test_prompt_injection.py`), including delimiter breakout in a `User-Agent`, `"accept"` firewall bypasses, broad CIDR blocks, hallucinated event IDs, shell commands, and malformed responses.

### 3. Signal cooperative AI agents to stop

Blocked responses carry a machine-readable stop protocol, `ai-ngfw-stop-v1`, intended for cooperative autonomous clients and AI agents:

- **Headers:** `X-AI-NGFW-Blocked: true`, `X-AI-NGFW-Directive: cease-requests`, `X-AI-NGFW-Stop: 1`, `X-AI-NGFW-Protocol: ai-ngfw-stop-v1`, `X-AI-NGFW-Policy`, `X-AI-NGFW-Event-ID`, and `Retry-After` on `429`.
- **Bodies:** HTML block pages include matching `meta` tags and a policy link; JSON responses include a `stop` object with the directive, scope, reason, event ID, and policy URL.
- **Policy document:** `GET /.well-known/ai-ngfw-policy.json` states the protocol, blocked status codes, detection headers/meta fields, and instructs automated clients to cease requests, not retry, and not attempt evasion.
- **Category-aware denial message:** the block page can display a short analyst-written message that names the attack category, states that the request was blocked and recorded, and tells the client to stop or wait. It is validated or replaced with deterministic fallback copy and never exposes signatures, paths, payloads, or identifiers.

These signals help observability and cooperation, but they are **not an enforcement mechanism**. A hostile autonomous attacker can ignore text, rotate source IPs, and change its User-Agent. What actually stops it is deterministic request blocking, escalating cooldowns, origin cloaking (apps published only through the WAF), and upstream shared edge rate limits or bot controls. In-memory per-source counters do not coordinate across WAF replicas or track IP-hopping attackers, so internet-facing services should pair AI-NGFW with shared edge throttling and bot-management defenses.

## How it protects your servers and network equipment

For network-level protection, route the traffic of a server or protected subnet through the AI-NGFW Linux gateway, or mirror a copy of traffic to IDS sensors for detection evidence.

```mermaid
flowchart LR
    Internet[Internet and untrusted networks] --> Router[Router, switch, or existing firewall]
    Router -->|Route protected traffic| Gateway[AI-NGFW Linux gateway]
    Gateway --> Protected[Protected servers and subnet]
    Router -. optional mirrored traffic .-> IDS[Suricata and Zeek sensors]
    Gateway -. signed policy sync and telemetry .-> Control[AI-NGFW control plane]
    IDS -. alerts and observations .-> Control
    Control --> Operator[Operator dashboard and incident review]
    Control --> Policy[Policy validation, signing, approval]
    Policy --> Gateway
```

1. **Steer traffic through the enforcement point.** Configure your router, switch, or existing firewall to route protected traffic through the Linux gateway. Mirroring traffic to Suricata/Zeek gives you detection evidence without inline blocking, while the gateway is the enforcement point.
2. **Enforce with `nftables`.** The gateway runs the sync agent (`gateway/agent/sync_agent.py`) and policy applier (`gateway/agent/policy_applier.py`). Policies are schema-validated, integrity-checked (SHA-256 + HMAC-SHA256), compiled and dry-run with `nft -c -f`, then applied atomically. Invalid or broken policies are rejected before touching the live ruleset, and a `known_good.nft` fallback is kept locally.
3. **Keep enforcing through outages.** The gateway pulls signed policy and reports heartbeats to the control plane using a scoped gateway token (mTLS is supported for HTTPS connections). If the control plane, API, or AI services are down, the gateway stays in `offline_resilient` mode enforcing its last known-good signed policy and queues telemetry for later delivery.
4. **Collect detection evidence.** Suricata and Zeek contribute alerts and flow observations. The event pipeline normalizes, schema-validates, correlates, and idempotently stores them in PostgreSQL so repeated ingestion does not duplicate records.
5. **Review, approve, deploy, roll back.** Operators review correlated incidents in the dashboard. AI-assisted investigation drafts recommendations; a human approves a validated, signed policy; deployment targets the gateway nodes. If something goes wrong, an operator or the gateway can roll back to the known-good policy.
6. **Treat untrusted logs as untrusted.** HTTP URIs, User-Agents, DNS names, TLS SNI values, and raw sensor strings are treated as attacker-controlled data and never passed directly to firewall commands, SQL queries, training sets, or unguarded LLM prompts.

This is the intended deployment pattern. The repository includes an isolated routed-gateway lab and Suricata/Zeek sensor workflows, but not vendor-specific automation for every router, switch, firewall, server OS, or appliance. A system is protected only when its traffic is routed through an enforcement point or sent to an integrated sensor.

## Architecture

```mermaid
flowchart TB
    Client(["Visitors & API clients"])
    Internet(["Internet & untrusted networks"])

    subgraph DP["Data plane"]
        AppWAF["Application WAF<br/>inline reverse-proxy sensor"]
        Origin["Web app / API origin"]
        Sensors["Suricata + Zeek sensors"]
        Gateway["nftables gateway + local agent"]
        Subnet["Servers & subnet"]
    end

    subgraph IP["Intelligence plane"]
        Events["Event collection & correlation"]
        AIDRE["AIDRE guardrails"]
        ML["Experimental ML scoring"]
        LLM["Constrained LLM analyst"]
    end

    subgraph CP["Control plane"]
        API["Laravel API<br/>behind API WAF"]
        UI["React operator dashboard"]
        DB[("PostgreSQL")]
        Policy["Policy validation, signing & rollback"]
    end

    Client -->|HTTP / HTTPS| AppWAF
    AppWAF -->|Allowed| Origin
    Internet -.->|Routed traffic| Gateway
    Gateway -->|Protected traffic| Subnet

    AppWAF -->|Evidence| Events
    Sensors -->|Evidence| Events
    Gateway -->|Telemetry| Events
    Events --> ML
    Events --> LLM
    AIDRE -.->|validates & constrains| ML
    AIDRE -.->|redacts & guards| LLM
    ML --> API
    LLM --> API
    API <--> UI
    API <--> DB
    UI -->|Operator approval| Policy
    Policy -->|Signed policy| Gateway

    classDef data fill:#e0f2fe,stroke:#0284c7,color:#0c4a6e
    classDef intel fill:#fef3c7,stroke:#d97706,color:#78350f
    classDef control fill:#ede9fe,stroke:#7c3aed,color:#4c1d95
    class AppWAF,Origin,Sensors,Gateway,Subnet data
    class Events,AIDRE,ML,LLM intel
    class API,UI,DB,Policy control
```

The three planes have different responsibilities:

| Plane | Responsibility | Main project areas |
| --- | --- | --- |
| **Data** | Inspect app requests and network traffic; enforce local rules | `sensors/`, `gateway/` |
| **Intelligence** | Normalize evidence, score flows, investigate incidents, and protect the AI pipeline | `event-processing/`, `ai-engine/`, `ai-defense/` |
| **Control** | Provide operator workflows, store evidence, validate and sign policies | `frontend/react/`, `backend/laravel/`, `policy-engine/`, `database/` |

## Request and incident lifecycle

A blocked request never waits on a model, and an AI recommendation never becomes a rule without a human in the loop:

```mermaid
sequenceDiagram
    autonumber
    participant Client as Visitor / Attacker
    participant WAF as App WAF (inline)
    participant Origin as Protected App
    participant CP as Control Plane (Laravel)
    participant Analyst as LLM Analyst (advisory)
    participant Op as Operator / Dashboard
    participant GW as Gateway Agent

    Client->>WAF: HTTP request
    WAF->>WAF: Deterministic inspection
    alt Blocked
        WAF-->>Client: 403 Response
    else Allowed
        WAF->>Origin: Forward request
        Origin-->>Client: Response
    end
    WAF-)CP: Security events / telemetry
    CP-)Analyst: Minimized evidence, AES-256-GCM (severity 2+)
    Analyst--)CP: Advisory report
    CP->>Op: Incident inbox + AI report
    Op->>CP: Review & approve policy
    CP->>GW: Validated, signed policy
    GW->>GW: nft -c dry-run, then apply
    GW--)CP: Heartbeat & telemetry
```

## AIDRE: AI Defense and Resilience Engine

AIDRE wraps the intelligence plane so that poisoning, tampering, drift, prompt injection, and model abuse are handled as first-class security problems.

| Threat category | Implemented module | Control behavior |
| --- | --- | --- |
| **Training data poisoning** | `ai-defense/dataset-governance/governance.py` | Requires `approved: true`, `approved_by`, finite numeric checks, SHA-256 manifest match, and chronological flow-ID-disjoint splitting |
| **Model artifact tampering** | `ai-defense/model-integrity/signing.py`, `ai-engine/model-registry/registry.py` | Verifies SHA-256 + HMAC-SHA256 release signature (`*.sig.json`) before `joblib.load` |
| **Model drift** | `ai-defense/model-monitoring/drift.py` | Tracks per-feature Z-score mean shifts (`z_threshold = 3.0`) on `/drift` |
| **Prompt injection and leakage** | `ai-defense/prompt-injection-defense/redaction.py`, `guard.py` | Strips sensitive headers/payloads, redacts tokens/emails, escapes `<untrusted_network_evidence>`, flags injection patterns, and enforces grounded `event_id` validation |
| **API and model abuse** | `ai-defense/api-abuse-detection/limiter.py`, `api_monitor.py` | `X-API-Key` authentication, sliding-window rate limiting, HTTP method/route conformance, and injection pattern checks |
| **Control-plane and policy tampering** | `policy-engine/signing/integrity.py`, `policy-engine/rollback/deployer.py` | Canonical SHA-256 + HMAC-SHA256 verification, `nft -c -f` dry-run validation, automatic rollback to `known_good.nft`, and `offline_resilient` gateway sync |
| **AI compromise containment** | `ai-engine/model-registry/serve.py` (`/admin/disable`), `policy-engine/recommendations/risk_response.py` | Level 4 containment disables compromised AI inference (`503`) while `nftables` keeps enforcing trusted baseline policies |

The WAF-to-analyst channel uses an AES-256-GCM authenticated-encryption envelope with a fresh random nonce per message, protocol-version binding, stale-message rejection, replay rejection, and key rotation after compromise. The inline WAF remains the enforcement authority: a missing key, unavailable analyst, or full advisory queue never delays or weakens deterministic WAF decisions.

## Security incidents and AI analysis

Security Incidents is the operator's incident inbox. AI analysis is a capability within that workflow, rather than a separate incident queue:

1. The operator opens an incident to review correlated alerts, severity, status, and evidence.
2. The operator can run AI analysis from that incident and view the report in the same details panel.
3. The report is advisory. A human reviews proposed actions; the LLM does not directly change firewall rules.

## Benchmarks and results

> **Read this first:** `lab-flows-benchmark` is a deterministic synthetic distribution built for reproducible pipeline verification. Perfect Random Forest scores reflect clear synthetic class separation and must **not** be read as production detection accuracy. Full methodology and limitations are in the [research evaluation report](docs/research-report.md).

<p align="center">
  <img src="docs/assets/ml-benchmark.svg" alt="Held-out test metrics: Isolation Forest vs Random Forest on the synthetic lab-flows-benchmark" width="860">
</p>

<p align="center">
  <img src="docs/assets/poisoning-resilience.svg" alt="Impact of 0, 10, and 25 percent training-label flip poisoning on F1, recall, and false-positive rate" width="860">
</p>

<p align="center">
  <img src="docs/assets/evasion-resilience.svg" alt="Detection of clean and perturbed attack flows for Isolation Forest and Random Forest" width="860">
</p>

### Pipeline and resilience highlights

| Measurement | Result | Context |
| --- | --- | --- |
| Event normalization throughput | **45,774.2 events/sec** | 2,000 Suricata records (`tests/performance/benchmark_pipeline.py`) |
| Policy validation + `nftables` compile | **0.0248 ms/policy** | 500 iterations |
| Telemetry ingestion | **16 events across 5 flows, 0 failures** | Re-ingestion: 0 new rows, 16 deduplicated (100% idempotent) |
| Gateway outage behavior | **Kept enforcing signed policy while API was stopped** | `verify_phase9.ps1`: synced `v0.9.1`, blocked HTTP 80 offline, rolled back to `v0.3.1` on recovery |
| Prompt-injection suite | **100% of simulated compromised outputs rejected** | Indirection patterns, delimiter breakout, `"accept"` bypasses, `0.0.0.0/0` blocks, shell commands, non-JSON |
| Automated suites | **19/19 Python unit · 2/2 adversarial · 4/4 Laravel (31 assertions)** | In-container ML/LLM FastAPI checks and React production build also verified |

## Design principles

- **Deterministic enforcement first:** WAF rules and validated local policies make allow/block decisions. AI analysis does not sit in the request's blocking path.
- **AI advises; operators authorize:** ML scores and LLM recommendations are signals for investigation, never privileged commands.
- **Keep a trusted recovery path:** The gateway can continue enforcing its last known-good signed policy when the control plane or AI services are unavailable.
- **Treat observations as untrusted:** Requests, headers, sensor logs, threat feeds, and model/LLM outputs are validated, bounded, and handled as untrusted input.
- **Minimize sensitive evidence:** Redact secrets and unnecessary data before sending incident evidence to an analyst.
- **Make changes auditable and reversible:** Policy updates are validated, signed, recorded, and designed to support rollback.

## Scope and limitations

### Included in this research prototype

- HTTP reverse-proxy WAF and reusable Compose template for an app behind the WAF; HTTPS requests are inspectable after TLS termination at the WAF or a trusted edge in front of it.
- Isolated routed-gateway enforcement for servers and network segments using `nftables`.
- Suricata/Zeek sensor workflows for packet and event evidence.
- Control-plane API WAF, event ingestion, React dashboard, and PostgreSQL-backed records.
- Optional ML inference and constrained LLM incident analysis.
- Prompt-injection defenses, dataset governance, model-integrity checks, rate controls, and policy-signing modules.
- Isolated gateway and sensor labs using `nftables`, Suricata, and Zeek.

### What it does not promise

- It cannot protect an app that visitors can reach directly around the WAF. Restrict the origin to WAF traffic before switching production DNS.
- It cannot inspect HTTPS content while traffic remains encrypted. TLS must terminate at the WAF or a trusted edge before the request reaches the inspector; a TLS-passthrough path is not inspected at the HTTP layer.
- It does not install a host-based endpoint agent. Server traffic is protected only when it traverses a configured gateway or is observed by an integrated sensor.
- It does not automatically configure every router, switch, or commercial firewall. Network devices must be configured to route or mirror traffic, and vendor-specific management integrations are not included.
- A denial-page message cannot force an autonomous attacker or its AI to stop. Enforcement and upstream protections must do that.
- The included synthetic ML benchmark is not evidence of production detection accuracy. Calibrate and evaluate models on representative, approved data.
- In-memory source cooldowns do not coordinate across WAF replicas and do not identify an actor who changes IPs. Use shared edge rate limits and bot controls for internet-facing services.
- Research artifacts such as eBPF/XDP and Coraza integrations may need environment-specific runtime and kernel integration.

## Run the local demo

Requirements: Docker Desktop with Docker Compose v2, plus enough memory for the services you enable.

1. Copy the environment template and replace the local credentials. Keep `.env` private:

   ```powershell
   Copy-Item .env.example .env
   ```

   The Bash equivalent is `cp .env.example .env`. Add LLM credentials only if you want to enable external analysis; the deterministic WAF works without them.

2. Start the control plane, dashboard, and both demo apps behind their own WAF instances:

   ```bash
   docker compose \
     -f docker-compose.yml \
     -f sensors/novacart/novacart-waf.fragment.yml \
     -f sensors/taskmanager/taskmanager-waf.fragment.yml \
     --profile phase8 up -d --build
   ```

3. Open the local services:

   | URL | Service |
   | --- | --- |
   | `http://127.0.0.1:5173` | Operator dashboard |
   | `http://127.0.0.1:8090` | NovaCart demo through its WAF |
   | `http://127.0.0.1:8086` | TaskManager demo through its WAF |
   | `http://127.0.0.1:8080` | Control-plane API through its API WAF |

Apps are not published directly by these demo fragments. Keep that arrangement when adapting the template: expose the WAF, and let only the WAF reach the app on the private Compose network.

To place your own Compose app behind the WAF, see [the App WAF guide](sensors/app-waf/README.md). For a remote app on Spaceship and a WAF on Railway, follow the [Railway deployment guide](docs/railway-deployment.md) and configure an origin restriction before DNS cutover.

## Milestones

```mermaid
timeline
    title AI-NGFW lab milestones
    Phases 1-3 : Architecture and threat model : Suricata + Zeek offline capture comparison
    Phases 2-4 : Isolated routed lab : nftables validate, enforce, and rollback
    Phase 5 : Telemetry pipeline : Normalize, correlate, idempotent PostgreSQL ingest
    Phases 6-7 : AI intelligence : Signed ML model registry : Constrained LLM analyst
    Phase 8 : Control plane : Laravel API behind API WAF : React operator dashboard
    Phases 9-10 : Resilience and AIDRE : Offline fail-secure test : Poisoning, evasion, and prompt-injection controls
    v1.0.0 : Research evaluation : Documented results and limitations
```

## Repository map

```text
ai-defense/          AI security controls and resilience modules
ai-engine/           ML inference, threat intelligence, and LLM analyst
backend/laravel/     Control-plane API
database/            Database schema and migrations
docs/                Architecture, setup, deployment, and research notes
event-processing/    Event normalization, correlation, and storage
frontend/react/      Operator dashboard
gateway/             Gateway agent, policy sync, and nftables lab
policy-engine/       Policy validation, signing, approval, and rollback
sensors/             App WAF, API WAF, network sensors, and demo apps
tests/               Unit, adversarial, integration, and evaluation suites
```

## Documentation

- [Architecture overview](docs/architecture.md)
- [Installation and environment setup](docs/installation.md)
- [App WAF template](sensors/app-waf/README.md)
- [Railway deployment: WAF in front of Spaceship](docs/railway-deployment.md)
- [Threat model](docs/threat-model.md)
- [AI defense and resilience](docs/ai-defense.md)
- [LLM analyst and prompt-injection defense](docs/llm-analyst.md)
- [ML models and evaluation limits](docs/ai-models.md)
- [Control-plane API reference](docs/api-reference.md)
- [Disaster recovery and rollback](docs/disaster-recovery.md)
- [Research evaluation report](docs/research-report.md)

## Security

Use only on systems and networks you own or are authorized to protect. Start in the isolated lab, review the [threat model](docs/threat-model.md), and do not treat AI output as trusted policy. Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md). Never commit `.env` files, API keys, signing keys, or private certificates.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for repository conventions and the contribution workflow. Issues and pull requests that improve tests, documentation, or lab reproducibility are welcome.

## License

Licensed under the [Apache License 2.0](LICENSE) — you may obtain a copy of the license at <http://www.apache.org/licenses/LICENSE-2.0>.

Copyright 2026 AI-NGFW contributors.
