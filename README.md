# AI-NGFW: Hybrid AI-Driven Next-Generation Firewall

Research prototype and 36-week development platform for a cloud-managed, hybrid AI-driven Next-Generation Firewall (AI-NGFW) with an integrated **AI Defense & Resilience Engine (AIDRE)**.

## Scope & Core Principles

- **Authorized traffic only**: Protects networks and applications whose traffic is deliberately routed through or inspected by the AI-NGFW gateway.
- **Fail-secure deterministic enforcement**: Deterministic firewall policies (`nftables` / Suricata IPS) continue operating independently if AI services or the control plane are unavailable or compromised.
- **Constrained AI intelligence**: ML models detect anomalies and classify traffic; the LLM acts strictly as an evidence-grounded security analyst—never as an unrestricted enforcement authority.
- **AIDRE cross-cutting defense**: Protects datasets, model artifacts, inference APIs, prompts, and signed policy distribution against adversarial manipulation.

## Architecture Planes

1. **Data Plane** (`gateway/`, `sensors/`): Linux routing & conntrack, `nftables`, Suricata IDS/IPS, Zeek telemetry, Coraza WAF (later phase), and gateway agent.
2. **Intelligence Plane** (`event-processing/`, `ai-engine/`, `ai-defense/`): Telemetry collector/normalizer, feature extractor, ML anomaly detection & classification, threat intelligence, LLM analyst, and AIDRE controls.
3. **Control Plane** (`policy-engine/`, `backend/laravel/`, `frontend/react/`, `database/`): Policy validation/signing/rollback, Laravel API, React + Vite dashboard, and PostgreSQL.

## Current Milestone: Phase 1 — Environment Preparation (`v0.1.0` target)

See [docs/installation.md](docs/installation.md) for workstation prerequisites (WSL2 + Ubuntu 24.04, Docker Desktop, `.wslconfig` memory bounds) and the verification workflow.

### Quick Start (once WSL2 & Docker Desktop are installed)

```bash
cp .env.example .env
docker compose --profile phase1 config
```

## Documentation

- [Architecture Overview](docs/architecture.md)
- [Installation & Environment Setup](docs/installation.md)
- [Threat Model (Initial Draft)](docs/threat-model.md)
- [Security Policy](SECURITY.md)
- [Contributing Guidelines](CONTRIBUTING.md)
