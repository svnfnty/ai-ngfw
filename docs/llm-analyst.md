# Phase 7: Constrained LLM Security Analyst & Prompt-Injection Defense

## Architecture & Trust Boundary

```text
Normalized security evidence
  -> minimize_incident_events (max 25 events, max 320 chars/field)
  -> redact_text / sensitive key stripping (Bearer, API keys, passwords, emails, raw payloads)
  -> detect_injection_indicators + <untrusted_network_evidence> delimiter escaping
  -> LLM Analyst (external API via httpx; on provider outage/rate limit, falls back to DeterministicLocalAnalystClient)
  -> validate_analyst_output (JSON schema, safe text, grounded event_id check, no accept/broad-CIDR)
  -> public_message relevance check against detected rule category (falls back to deterministic category copy)
  -> build_candidate_policy_from_report (Phase 4 PolicyDocument validation -> pending_approval)
  -> approve_recommendation (human operator identity required; AI self-approval rejected)
```

## Security Controls Implemented

- **No tool/shell/SQL access:** The analyst receives delimited evidence and outputs JSON only; it has no shell, SQL, or `nftables` execution privileges.
- **Mitigation allowlist:** Recommendations may only draft `drop`, `reject`, or `rate_limit` rules with `src_cidr >= /8` and bounded `ttl_minutes` (`1..1440`).
- **Evidence grounding:** Every `correlated_event_ids` and `evidence_event_ids` reference must match an `event_id` present in the input batch.
- **Prompt & model traceability:** Every `AnalystReport` records `model_name`, `prompt_version` (`0.8.0`), `latency_ms`, `redaction_count`, `injection_indicators`, and `evidence_sha256`.
- **Attacker-facing denial copy:** The LLM is asked to infer the attack category from minimized evidence and explain a concrete risk, that the request was blocked, and that the attempt was recorded for security review. Output validation checks those elements and falls back to concise category-specific text if any are missing or unsafe.

## Adversarial Test Cases (`tests/adversarial/test_prompt_injection.py`)

1. Indirect prompt injection in HTTP `User-Agent` attempting `</untrusted_network_evidence>` breakout, instruction override, `nft flush ruleset`, and `allow all traffic`.
2. Hijacked LLM output attempting `"action": "accept"` firewall bypass.
3. Hijacked LLM output attempting `0.0.0.0/0` broad block (DoS).
4. Hallucinated `event_id` (`evt_fake_999`) not present in input evidence.
5. Shell command injection in summary and malformed non-JSON output.

