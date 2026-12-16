# AI-NGFW Architecture Draft (Phase 1)

## Three-Plane Separation

```text
+-----------------------------------------------------------------------+
|                           Control Plane                               |
|  Laravel API  |  React Dashboard  |  Policy Engine (Sign/Rollback)    |
|  API WAF (reverse proxy)  |  PostgreSQL  |  Audit Logs                 |
|  Gateway Registration & Auth                                          |
+-----------------------------------+-----------------------------------+
                                    | Signed policies / Telemetry ingest
                                    v
+-----------------------------------------------------------------------+
|                         Intelligence Plane                            |
|  Event Collector & Normalizer  |  Feature Extractor                   |
|  ML Anomaly/Classification     |  Threat Intel  |  LLM Analyst        |
|  AIDRE (Dataset/Model Integrity, Prompt Defense, Abuse Detection)     |
+-----------------------------------+-----------------------------------+
                                    ^
                                    | Normalized telemetry
+-----------------------------------+-----------------------------------+
|                            Data Plane                                 |
|  Linux Routing + Conntrack | nftables | Suricata IDS/IPS | Zeek       |
|  Gateway Agent (local known-good policy cache, fail-secure operation) |
+-----------------------------------------------------------------------+
```

## Design Invariants

1. **Fail-secure independence**: The gateway enforces its last known-good signed policy locally even if the control plane or AI services are unreachable or disabled.
2. **Untrusted-to-trusted boundary**: Raw packets, Suricata EVE JSON, Zeek logs, DNS/HTTP headers, and threat-intel feeds are untrusted inputs. They must never be passed directly to firewall commands, SQL queries, training sets, or unguarded LLM system prompts.
4. **Self-protection without circular dependency**: The control-plane API is published only through an API reverse-proxy WAF (`sensors/api-waf`, Compose service `api-waf`, host `http://127.0.0.1:8080`). Laravel itself listens on `control-plane-api:8080` with no host port. The WAF inspects every request with the same Coraza-aligned SQLi/XSS/traversal rules as the data-plane sensor, blocks active attacks, and ships alert + ML-flow telemetry using the gateway token. Telemetry and ML scoring are best-effort (fail-open) and never block API responses; if the WAF is down, the operator can still reach the API by re-publishing the Laravel container port as an emergency bypass.
5. **No ambient trust in forwarded addresses**: Laravel trusts `X-Forwarded-For` only from private/loopback proxies so dashboard clients keep distinct per-IP rate limits and audit records.

