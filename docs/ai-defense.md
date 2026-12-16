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

