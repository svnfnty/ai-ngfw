<div align="center">

# AI-NGFW — AI Next Generation Firewall

**Layered, deterministic enforcement for web apps, servers, and network segments — with AI that investigates, advises, and never pulls the trigger.**

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)
[![Status: Research Prototype](https://img.shields.io/badge/Status-Research%20Prototype-orange.svg)](#scope-and-limitations)
[![Docker Compose](https://img.shields.io/badge/Docker-Compose%20v2-2496ED.svg?logo=docker&logoColor=white)](#run-the-local-demo)
[![Python](https://img.shields.io/badge/Python-3.12-3776AB.svg?logo=python&logoColor=white)](#architecture)
[![Laravel](https://img.shields.io/badge/Laravel-PHP%20API-FF2D20.svg?logo=laravel&logoColor=white)](#architecture)
[![React](https://img.shields.io/badge/React%2019%20%2B%20Vite-Operator%20Dashboard-61DAFB.svg?logo=react&logoColor=black)](#run-the-local-demo)

[Quick start](#run-the-local-demo) · [Architecture](#architecture) · [Results](#benchmarks-and-results) · [Docs](#documentation)

</div>

> **Project status:** Research prototype and isolated lab. It is not a certified or turnkey production security service. Validate every component against your environment before deployment.

## Why AI-NGFW?

A next-generation firewall should not ask a language model for permission to block an attack.

AI-NGFW separates the two jobs:

- **Enforcement is deterministic.** WAF rules, validated `nftables` policy, and a local gateway agent make every allow/block decision — even when the control plane or AI services are offline.
- **AI is an investigator, not an operator.** ML models score traffic features and a constrained LLM analyst drafts incident summaries over redacted evidence. Findings are advisory until a human approves a validated, signed policy change.
- **The AI pipeline is treated as attack surface.** AIDRE adds dataset governance, model signing, drift monitoring, prompt-injection defenses, rate limits, and containment controls around the intelligence layer itself.

The result is a full three-plane lab — data, intelligence, and control — that you can run locally with Docker Compose and evaluate end to end.

## What it does

| Capability | How it works |
| --- | --- |
| **Protect HTTP and HTTPS applications** | An inline reverse-proxy WAF inspects requests, blocks configured attack patterns, applies request-size and probing controls, and forwards allowed traffic to the app. HTTPS must be decrypted at the WAF or a trusted TLS edge before inspection. |
| **Protect servers and network segments** | A Linux gateway enforces policy for systems whose traffic is routed through it — network-level protection, not an endpoint agent on each host. |
| **Use existing network equipment and sensors** | Routers, switches, and existing firewalls steer traffic through the gateway or mirror traffic to sensors when configured to do so. Suricata and Zeek supply detection and telemetry workflows. |
| **Collect security evidence** | WAF and network sensors send events to a shared control plane for review and correlation. |
| **Add AI-assisted investigation** | ML models score selected traffic features. A constrained LLM analyst summarizes redacted incident evidence and drafts recommendations. |
| **Keep policy changes controlled** | Recommendations are validated and require operator approval before signed policies reach a gateway agent. |
| **Explore network enforcement** | An isolated Linux lab demonstrates gateway routing, `nftables` rules, and Suricata/Zeek sensor workflows. |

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
        WAF-->>Client: 403 response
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

## Protecting a web application

Route the app through the WAF and keep the app itself off public host ports. HTTP can be inspected directly. For HTTPS, terminate TLS at the WAF or at a trusted edge/load balancer in front of it, then pass the decrypted request to the WAF. Allowed requests reach the origin; denied requests stop at the WAF. Security events can be sent to the shared control plane.

```mermaid
flowchart LR
    Client[Visitors and API clients] -->|HTTP or HTTPS| TLS[TLS termination for HTTPS]
    TLS -->|Inspectable HTTP request| WAF[AI-NGFW App WAF]
    WAF -->|Allowed request| App[Your web app or API]
    WAF -->|Denied request| Block[403 response]
    WAF -. security events .-> CP[Shared control plane]
    CP --> Incidents[Security incident records]
    Incidents --> Analysis[ML signals and optional LLM analysis]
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

**For more than one app:** the current WAF container is configured with one trusted `UPSTREAM_URL`. Run a WAF instance for each app, then send both instances' telemetry to the same control plane. The included NovaCart and TaskManager demo apps use this pattern. A single public gateway that routes multiple apps by hostname needs explicit multi-origin routing configuration.

## Protecting servers and network equipment

For network-level protection, route the traffic for a server or protected subnet through the AI-NGFW Linux gateway. Existing routers or switches can provide that path, and packet mirroring can send a copy of traffic to IDS sensors. The gateway applies its local `nftables` policy; Suricata and Zeek can add network detection evidence to the incident workflow.

```mermaid
flowchart LR
    Internet[Internet and untrusted networks] --> Router[Router, switch, or existing firewall]
    Router -->|Route protected traffic| Gateway[AI-NGFW Linux gateway]
    Gateway --> Protected[Protected servers and subnet]
    Router -. optional mirrored traffic .-> IDS[Suricata and Zeek sensors]
    Gateway -. policy and telemetry .-> Control[AI-NGFW control plane]
    IDS -. alerts and observations .-> Control
    Control --> Operator[Operator dashboard and incident review]
```

This is the intended deployment pattern. The repository includes an isolated routed-gateway lab and Suricata/Zeek sensor workflows. It does not include vendor-specific automation for every router, switch, firewall, server operating system, or appliance. A system is protected only when its traffic is routed through an enforcement point or sent to an integrated sensor.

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
