# AI-NGFW: Hybrid AI-Driven Next-Generation Firewall

Research prototype and full 10-phase implementation of a cloud-managed, hybrid AI-driven Next-Generation Firewall (**AI-NGFW**) with an integrated **AI Defense & Resilience Engine (AIDRE)**.

## Core Principles

- **Authorized traffic only:** Protects networks and applications deliberately routed through or inspected by the AI-NGFW gateway.
- **Fail-secure deterministic enforcement:** Local `nftables` enforcement (`baseline.nft` / `known_good.nft`) continues operating independently if AI services or the control plane are offline or compromised.
- **Constrained AI intelligence:** ML models provide advisory anomaly scores (`confidence: null` when uncalibrated); the LLM analyst summarizes evidence-grounded incidents and drafts `pending_approval` recommendations without direct firewall/shell/SQL access.
- **AIDRE cross-cutting defense:** Enforces dataset approval & SHA-256 governance, HMAC-signed model releases, drift & rate-limit monitoring, secret redaction, prompt-injection defense, and signed policy sync with rollback.

## Architecture Planes

1. **Data Plane** (`gateway/`, `sensors/`): `nftables` validation/rollback, Suricata, Zeek, Coraza WAF rules, eBPF/XDP research filter, and resilient `sync_agent.py`.
2. **Intelligence Plane** (`event-processing/`, `ai-engine/`, `ai-defense/`): Python telemetry collector/normalizer/correlator, Isolation Forest & Random Forest pipeline, FastAPI `/predict` & `/analyze` services, DNS/TLS/IOC analyzers, and AIDRE testing modules.
3. **Control Plane** (`policy-engine/`, `backend/laravel/`, `frontend/react/`, `database/`): Laravel 13 RBAC API (separate human & gateway tokens), React + Vite 13-view SOC dashboard, PostgreSQL 16 schema, an API reverse-proxy WAF in front of the Laravel API, and AWS Terraform IaC (`infrastructure/cloud/aws/`).

## Verification Suites

- **Python unit & adversarial tests:**
  ```bash
  python3 -m unittest discover -s tests/unit -v
  python3 -m unittest discover -s tests/adversarial -v
  python3 tests/performance/benchmark_pipeline.py
  ```
- **Laravel PHPUnit suite:** `php artisan test` inside `backend/laravel/`
- **Docker Compose lab profiles:** `suricata`, `zeek`, `phase2`, `phase5`, `phase6`, `phase7`, `phase8` (see `tests/network/`, `tests/ml/`, `tests/integration/`).

## Documentation

- [Architecture Overview](docs/architecture.md)
- [Installation & Environment Setup](docs/installation.md)
- [Virtual Network Topology](docs/topology.md)
- [Disaster Recovery & Rollback](docs/disaster-recovery.md)
- [ML Models & Evaluation](docs/ai-models.md)
- [LLM Analyst & Prompt Defense](docs/llm-analyst.md)
- [Control Plane API Reference](docs/api-reference.md)
- [Cloud Deployment Guide](docs/deployment.md)
- [AIDRE Security Architecture](docs/ai-defense.md)
- [Final v1.0.0 Research Report](docs/research-report.md)
