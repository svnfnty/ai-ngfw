# Security Policy

## Scope

`AI-NGFW` is an active cybersecurity research prototype. Do **not** deploy experimental rulesets or inline blocking on production or household networks.

## Safety Rules for Development

1. **Isolated test segments only**: Conduct all inline routing, nftables enforcement, and traffic replay inside isolated Docker networks or dedicated lab VMs.
2. **Never execute untrusted AI output**: LLM responses and ML scores must pass schema validation, policy engine validation, and explicit authorization before touching enforcement rules.
3. **No unverified training data**: Untrusted captured events must pass schema, provenance, and approval checks before entering training datasets.
4. **Secret hygiene**: Never commit `.env` files, API keys, mTLS private keys, or model signing keys.
5. **Authorized testing only**: Adversarial ML, prompt-injection, and evasion tests (e.g., ART, Garak) must target only locally owned lab models and test applications.

## Reporting Issues

If you discover a security flaw in the gateway agent, policy signing, or AI defense pipeline, document the reproduction steps privately in an internal security advisory before opening a public issue.

