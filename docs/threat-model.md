# AI-NGFW Initial Threat Model (Phase 1 Draft)

## Trust Boundaries

1. **External Network <-> Gateway Data Plane**: All ingress/egress packets are untrusted.
2. **Sensors (Suricata/Zeek) <-> Event Processing**: Sensor logs contain attacker-controlled strings (HTTP URIs, User-Agents, DNS names, TLS SNI) and must be treated as untrusted data.
3. **Event Processing <-> ML/LLM Intelligence Plane**: Telemetry must be schema-validated, size-bounded, and redacted before reaching ML feature extractors or the LLM analyst.
4. **Intelligence Plane <-> Policy Engine**: AI outputs are advisory only. Only validated, authorized, and cryptographically signed policies may be deployed to gateways.
5. **Control Plane <-> Gateway Agent**: Authenticated, rate-limited, and revocable communication (mTLS in later phases).

## Primary Threat Categories (AIDRE Scope)

- **Network & Data Plane**: Signature evasion, DoS/flooding against sensors or gateway, inline rule misconfiguration causing lockouts.
- **ML Pipeline**: Adversarial evasion examples, training data poisoning from unverified events, model extraction via unauthenticated API probing, artifact tampering.
- **LLM Security Analyst**: Indirect prompt injection embedded in HTTP/DNS/payload fields, secret/PII leakage to external LLM APIs, unsafe policy recommendations.
- **Control Plane**: Compromised gateway credentials, unauthorized policy push, policy rollback failure.

