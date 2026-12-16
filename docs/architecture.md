# AI-NGFW Architecture Draft (Phase 1)

## Three-Plane Separation

```text
+-----------------------------------------------------------------------+
|                           Control Plane                               |
|  Laravel API  |  React Dashboard  |  Policy Engine (Sign/Rollback)    |
|  PostgreSQL   |  Audit Logs       |  Gateway Registration & Auth      |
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
3. **Graduated response (Levels 0–4)**:
   - Level 0 (Normal): Allow by baseline policy + monitor
   - Level 1 (Suspicious): Increase telemetry + correlate
   - Level 2 (Elevated risk): Narrowly scoped rate limits/restrictions
   - Level 3 (Confirmed threat): Validated and authorized blocking policy
   - Level 4 (AI compromise suspected): Isolate AI functions, revoke credentials, preserve evidence, enforce trusted baseline policies

