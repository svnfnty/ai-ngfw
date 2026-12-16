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

## Quick Start (WSL2 + Docker Desktop)

1. Verify prerequisites — see [docs/installation.md](docs/installation.md):
   ```bash
   cp .env.example .env
   docker compose --profile phase1 run --rm lab-check
   ```
2. **Milestone `v0.1.0` — Offline Sensor Lab (Suricata + Zeek)**:
   ```bash
   python3 sensors/capture/generate_sample_pcap.py
   docker compose --profile suricata run --rm suricata
   docker compose --profile zeek run --rm zeek
   python3 event-processing/collector/compare_sensors.py
   ```
3. **Phase 2 — Isolated Virtual Network Gateway**:
   ```bash
   docker compose --profile phase2 up -d --build
   ```
   See [docs/topology.md](docs/topology.md) for verification and recovery steps.

## Documentation

- [Architecture Overview](docs/architecture.md)
- [Installation & Environment Setup](docs/installation.md)
- [Virtual Network Topology](docs/topology.md)
- [Threat Model (Initial Draft)](docs/threat-model.md)
- [Security Policy](SECURITY.md)
- [Contributing Guidelines](CONTRIBUTING.md)
