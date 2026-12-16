# Coraza WAF Integration (Phase 10)

Coraza complements the network-layer `nftables` + Suricata + Zeek gateway by inspecting HTTP Layer-7 requests against OWASP CRS-style rules (`rules/ai-ngfw-waf.conf`).
Keep `SecRuleEngine DetectionOnly` during initial lab tuning before switching specific rules to `deny`.

