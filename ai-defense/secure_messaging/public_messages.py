"""Attacker-facing denial messages derived from WAF rule metadata.

The analyst model authors the primary public_message from minimized evidence;
these deterministic category messages are the safe fallback when the LLM is
unavailable, rate-limited, or produces irrelevant/unsafe copy. Both paths name
the attempted act, why it is a threat, that the attempt is recorded for security
review, and that the request was blocked, without revealing signatures,
payloads, paths, exact rules, or internal identifiers.
"""

from __future__ import annotations

from typing import Any

_RULE_PRIORITY: tuple[str, ...] = (
    "200002",  # SQL injection
    "200003",  # XSS
    "200010",  # command injection
    "200012",  # SSRF
    "200013",  # XXE
    "200014",  # JNDI lookup injection
    "200016",  # NoSQL injection
    "200017",  # open redirect
    "200018",  # unsafe deserialization
    "200019",  # GraphQL introspection
    "200001",  # path traversal
    "200015",  # HTTP header injection
    "200004",  # scanner behavior
    "200005",  # sensitive path probe
    "200007",  # API documentation probe
    "200006",  # enumeration burst
    "200008",  # repeated violations
    "200009",  # rate limit
)

_RULE_MESSAGES: dict[str, str] = {
    "200002": (
        "SQL injection blocked; no query ran. Query tampering can expose or alter data. This threat was "
        "recorded for security review. Stop."
    ),
    "200003": (
        "Cross-site scripting (XSS) blocked; no script was served. Injected scripts can steal data or impersonate "
        "users. This threat was recorded for security review. Stop."
    ),
    "200001": (
        "Path traversal blocked; no file was returned. It can expose server files. This threat was recorded for "
        "security review. Stop."
    ),
    "200010": (
        "Command injection blocked; no command ran. It can execute on the server. This threat was recorded for "
        "security review. Stop."
    ),
    "200012": (
        "SSRF blocked; no internal service was contacted. It can reach protected systems. This threat was "
        "recorded for security review. Stop."
    ),
    "200013": (
        "XXE injection blocked; no external entity was loaded. It can expose files or trigger network access. "
        "This threat was recorded for review. Stop."
    ),
    "200014": (
        "JNDI lookup injection blocked; no lookup ran. It can trigger unsafe remote lookups. This threat was "
        "recorded for security review. Stop."
    ),
    "200016": (
        "NoSQL injection blocked; no query was altered. It can change or expose data. This threat was recorded "
        "for security review. Stop."
    ),
    "200017": (
        "Open redirect blocked; no redirect was issued. It can send users to malicious sites. This threat was "
        "recorded for review. Stop."
    ),
    "200018": (
        "Unsafe deserialization blocked; the payload was not processed. It can trigger unsafe object handling. "
        "This threat was recorded for review. Stop."
    ),
    "200019": (
        "GraphQL introspection blocked. It can expose API structure. This threat was recorded for security "
        "review. Stop."
    ),
    "200015": (
        "HTTP header injection blocked; no header was added. It can spoof responses. This threat was recorded "
        "for security review. Stop."
    ),
    "200004": (
        "Automated scanning blocked; the request was not forwarded. It can reveal exposed resources. This threat "
        "was recorded for review. Stop."
    ),
    "200005": (
        "Sensitive path probe blocked; no resource was returned. It can expose protected files. This threat was "
        "recorded for review. Stop."
    ),
    "200007": (
        "API documentation probe blocked; the endpoint is disabled. It can expose API details. This threat was "
        "recorded for review. Stop."
    ),
    "200006": (
        "High-volume enumeration blocked. It can reveal protected resources. This threat was recorded for "
        "security review. Stop."
    ),
    "200008": (
        "Repeated requests blocked; access is temporarily limited. Continued probing can reveal resources. This "
        "threat was recorded for review. Stop and wait."
    ),
    "200009": (
        "Rate limit exceeded; requests were blocked. Flooding can disrupt service. This threat was recorded for "
        "security review. Slow down and wait."
    ),
}

_RULE_MESSAGE_KEYWORDS: dict[str, tuple[str, ...]] = {
    "200002": ("sql", "sqli", "database"),
    "200003": ("xss", "script", "cross-site"),
    "200001": ("traversal", "filesystem", "path"),
    "200010": ("command", "shell", "code execution"),
    "200012": ("ssrf", "server-side request", "forgery", "internal network", "internal target"),
    "200013": ("xxe", "xml external", "external entity", "xml"),
    "200014": ("jndi", "lookup injection", "ldap"),
    "200016": ("nosql", "operator injection", "query operator"),
    "200017": ("redirect",),
    "200018": ("deserial", "serialized", "serialization"),
    "200019": ("graphql", "introspection", "schema"),
    "200015": ("header injection", "header"),
    "200004": ("scan", "automated", "probe"),
    "200005": ("path probe", "sensitive path", "recon", "probe"),
    "200007": ("documentation", "docs", "api probe"),
    "200006": ("enumeration", "burst", "scan", "probe"),
    "200008": ("repeated", "violation", "temporarily blocked", "cooldown"),
    "200009": ("rate limit", "too many", "slow down"),
}

_SIGNATURE_HINTS: tuple[tuple[tuple[str, ...], str], ...] = (
    (("sql injection",), "200002"),
    (("xss",), "200003"),
    (("path traversal",), "200001"),
    (("command injection",), "200010"),
    (("ssrf",), "200012"),
    (("xxe",), "200013"),
    (("jndi",), "200014"),
    (("nosql",), "200016"),
    (("open redirect",), "200017"),
    (("deserialization",), "200018"),
    (("graphql introspection",), "200019"),
    (("header injection",), "200015"),
    (("scanner user-agent",), "200004"),
    (("sensitive path probe", "passive recon"), "200005"),
    (("documentation endpoint",), "200007"),
    (("enumeration", "burst scan"), "200006"),
    (("repeated waf violations",), "200008"),
    (("rate limit",), "200009"),
)


def _event_rule_ids(events: list[dict[str, Any]]) -> set[str]:
    rule_ids: set[str] = set()
    for event in events:
        if not isinstance(event, dict):
            continue
        metadata = event.get("metadata")
        if not isinstance(metadata, dict):
            continue
        http_meta = metadata.get("http")
        sources = [http_meta, metadata]
        for source in sources:
            if not isinstance(source, dict):
                continue
            raw_ids = source.get("matched_rule_ids")
            if isinstance(raw_ids, list):
                rule_ids.update(str(rule_id) for rule_id in raw_ids if rule_id is not None)
    return rule_ids


def _event_signatures(events: list[dict[str, Any]]) -> list[str]:
    signatures: list[str] = []
    for event in events:
        if isinstance(event, dict):
            signature = event.get("signature")
            if isinstance(signature, str) and signature:
                signatures.append(signature.lower())
    return signatures


def _context_rule(events: list[dict[str, Any]]) -> str | None:
    rule_ids = _event_rule_ids(events)
    for rule_id in _RULE_PRIORITY:
        if rule_id in rule_ids:
            return rule_id
    for signature in _event_signatures(events):
        for hints, rule_id in _SIGNATURE_HINTS:
            if any(hint in signature for hint in hints):
                return rule_id
    return None


def attack_context_message(events: list[dict[str, Any]]) -> str | None:
    """Return category-specific denial copy for a recognized WAF rule, if any."""
    rule_id = _context_rule(events)
    return _RULE_MESSAGES.get(rule_id) if rule_id else None


_PUBLIC_MESSAGE_RECORD_KEYWORDS: tuple[str, ...] = (
    "record",
    "logged",
    "log ",
    "audit",
    "security review",
    "monitor",
)

_PUBLIC_MESSAGE_THREAT_KEYWORDS: tuple[str, ...] = (
    "threat",
    "risk",
    "malicious",
    "harm",
    "abuse",
    "attack",
)

_PUBLIC_MESSAGE_BLOCK_KEYWORDS: tuple[str, ...] = (
    "blocked",
    "denied",
    "deny",
    "rejected",
    "stopped",
    "not forwarded",
)

_PUBLIC_MESSAGE_REASON_KEYWORDS: tuple[str, ...] = (
    "because",
    " can ",
    " could ",
    " may ",
    " might ",
    "threaten",
    "risk",
    "enables",
    "allows",
)

_PUBLIC_MESSAGE_STOP_KEYWORDS: tuple[str, ...] = (
    "stop",
    "wait",
    "slow down",
    "cease",
    "do not continue",
    "do not retry",
)


def public_message_matches_attack_context(message: str, events: list[dict[str, Any]]) -> bool:
    """Require concise LLM copy to explain the threat, denial, review record, and stop instruction."""
    rule_id = _context_rule(events)
    lowered = message.lower()
    keywords = _RULE_MESSAGE_KEYWORDS.get(rule_id, ()) if rule_id else ()
    if keywords and not any(keyword in lowered for keyword in keywords):
        return False
    if not any(keyword in lowered for keyword in _PUBLIC_MESSAGE_RECORD_KEYWORDS):
        return False
    if not any(keyword in lowered for keyword in _PUBLIC_MESSAGE_THREAT_KEYWORDS):
        return False
    if not any(keyword in lowered for keyword in _PUBLIC_MESSAGE_BLOCK_KEYWORDS):
        return False
    if not any(keyword in lowered for keyword in _PUBLIC_MESSAGE_REASON_KEYWORDS):
        return False
    if not any(keyword in lowered for keyword in _PUBLIC_MESSAGE_STOP_KEYWORDS):
        return False
    return True


def public_denial_message(events: list[dict[str, Any]]) -> str:
    """Return bounded attacker-facing copy relevant to the detected action."""
    context_message = attack_context_message(events)
    if context_message:
        return context_message
    count = max(1, len(events))
    noun = "event" if count == 1 else "events"
    return (
        f"Suspicious activity from {count} related {noun} was blocked because it can expose protected resources. "
        "This threat was recorded for security review. Stop."
    )
