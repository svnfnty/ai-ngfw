# AI Next Generation Firewall (AI-NGFW)

**A research platform for protecting HTTP/HTTPS web applications, servers, and network segments with layered firewall enforcement and AI-assisted investigation.**

AI-NGFW is designed to sit in front of web applications and at network boundaries. It combines deterministic WAF and gateway rules with Suricata/Zeek telemetry, experimental machine-learning signals, and optional LLM analysis attached to security incidents. AI findings are advisory: operators review and approve policy changes before they are signed and sent to a gateway.

> **Project status:** Research prototype and isolated lab. It is not a certified or turnkey production security service. Validate every component against your environment before deployment.

## What it does

- **Protects HTTP and HTTPS applications:** An inline reverse-proxy WAF inspects HTTP requests, blocks configured attack patterns, applies request-size and probing controls, and forwards allowed traffic to the app. HTTPS traffic must be decrypted at the WAF or a trusted TLS-terminating edge before inspection.
- **Protects servers and network segments:** A Linux gateway can enforce policy for systems whose traffic is routed through it. This is network-level protection, not an endpoint agent installed on each server.
- **Uses existing network equipment and sensors:** Routers, switches, and existing firewalls can steer traffic through the gateway or mirror traffic to sensors when configured to do so. Suricata and Zeek provide detection and telemetry workflows.
- **Collects security evidence:** WAF and network sensors can send events to a shared control plane for review and correlation.
- **Adds AI-assisted investigation:** ML models score selected traffic features. A constrained LLM analyst can summarize redacted incident evidence and draft recommendations.
- **Keeps policy changes controlled:** Recommendations are validated and require operator approval before signed policies reach a gateway agent.
- **Explores network enforcement:** An isolated Linux lab demonstrates gateway routing, `nftables` rules, and Suricata/Zeek sensor workflows.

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

## Architecture

```mermaid
flowchart TB
    subgraph DataPlane[Data plane]
        AppWAF[Application WAF]
        Sensors[Suricata and Zeek sensors]
        Gateway[nftables gateway and local agent]
    end
    subgraph IntelligencePlane[Intelligence and resilience]
        Events[Event collection and correlation]
        ML[Experimental ML scoring]
        LLM[Constrained LLM analyst]
        AIDRE[AIDRE guardrails]
    end
    subgraph ControlPlane[Control plane]
        API[Laravel API behind API WAF]
        UI[React operator dashboard]
        DB[(PostgreSQL)]
        Policy[Policy validation, signing, and rollback]
    end
    AppWAF -->|Evidence| Events
    Sensors -->|Evidence| Events
    Events --> ML
    Events --> LLM
    AIDRE -. validates and constrains .-> ML
    AIDRE -. protects inputs and outputs .-> LLM
    ML --> API
    LLM --> API
    API <--> UI
    API <--> DB
    UI -->|Operator approval| Policy
    Policy -->|Signed policy| Gateway
    Gateway -->|Telemetry| Events
```

The three planes have different responsibilities:

| Plane | Responsibility | Main project areas |
| --- | --- | --- |
| **Data** | Inspect app requests and network traffic; enforce local rules | `sensors/`, `gateway/` |
| **Intelligence** | Normalize evidence, score flows, investigate incidents, and protect the AI pipeline | `event-processing/`, `ai-engine/`, `ai-defense/` |
| **Control** | Provide operator workflows, store evidence, validate and sign policies | `frontend/react/`, `backend/laravel/`, `policy-engine/`, `database/` |

## Security incidents and AI analysis

Security Incidents is the operator's incident inbox. AI analysis is a capability within that workflow, rather than a separate incident queue:

1. The operator opens an incident to review correlated alerts, severity, status, and evidence.
2. The operator can run AI analysis from that incident and view the report in the same details panel.
3. The report is advisory. A human reviews proposed actions; the LLM does not directly change firewall rules.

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

See [CONTRIBUTING.md](CONTRIBUTING.md) for repository conventions and the contribution workflow.
