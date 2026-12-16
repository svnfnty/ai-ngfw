"""Deterministic firewall policy schema, conflict validator, and nftables compiler.

AI outputs or control-plane payloads must pass strict structural validation here
before touching `nft -c` or live kernel enforcement.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

VALID_ACTIONS = frozenset({"accept", "drop", "reject"})
VALID_DIRECTIONS = frozenset({"forward", "input"})
VALID_PROTOCOLS = frozenset({"tcp", "udp", "icmp"})
SAFE_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
SAFE_COMMENT_RE = re.compile(r"^[A-Za-z0-9 ._:()/-]{0,120}$")
RATE_LIMIT_RE = re.compile(r"^([1-9][0-9]{0,4})/(second|minute|hour)$")


class PolicyValidationError(ValueError):
    """Raised when a firewall policy fails schema, safety, or conflict checks."""


def _parse_iso_utc(raw: str) -> datetime:
    text = raw.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    dt = datetime.fromisoformat(text)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _normalize_cidr(raw: str, field_name: str) -> str:
    try:
        net = ipaddress.ip_network(raw.strip(), strict=False)
    except ValueError as exc:
        raise PolicyValidationError(f"Invalid CIDR for {field_name}: {raw!r}") from exc
    if net.version != 4:
        raise PolicyValidationError(f"Only IPv4 CIDRs are supported in Phase 4 ({field_name}: {raw!r})")
    return str(net)


@dataclass(frozen=True)
class FirewallRule:
    rule_id: str
    action: str
    direction: str
    protocol: str
    src_cidr: str
    dst_cidr: str
    dst_port: int | None = None
    rate_limit: str | None = None
    expires_at: datetime | None = None
    log: bool = False
    comment: str = ""

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "FirewallRule":
        if not isinstance(data, dict):
            raise PolicyValidationError("Each rule must be an object")

        rule_id = str(data.get("rule_id", "")).strip()
        if not SAFE_ID_RE.match(rule_id):
            raise PolicyValidationError(f"Invalid rule_id: {rule_id!r}")

        action = str(data.get("action", "")).strip().lower()
        if action not in VALID_ACTIONS:
            raise PolicyValidationError(f"Rule {rule_id}: invalid action {action!r}")

        direction = str(data.get("direction", "forward")).strip().lower()
        if direction not in VALID_DIRECTIONS:
            raise PolicyValidationError(f"Rule {rule_id}: invalid direction {direction!r}")

        protocol = str(data.get("protocol", "")).strip().lower()
        if protocol not in VALID_PROTOCOLS:
            raise PolicyValidationError(f"Rule {rule_id}: invalid protocol {protocol!r}")

        src_cidr = _normalize_cidr(str(data.get("src_cidr", "")), f"{rule_id}.src_cidr")
        dst_cidr = _normalize_cidr(str(data.get("dst_cidr", "")), f"{rule_id}.dst_cidr")

        raw_port = data.get("dst_port")
        dst_port: int | None = None
        if raw_port is not None:
            if protocol == "icmp":
                raise PolicyValidationError(f"Rule {rule_id}: dst_port is not valid for icmp")
            if isinstance(raw_port, bool) or not isinstance(raw_port, int) or not (1 <= raw_port <= 65535):
                raise PolicyValidationError(f"Rule {rule_id}: invalid dst_port {raw_port!r}")
            dst_port = raw_port

        raw_rate = data.get("rate_limit")
        rate_limit: str | None = None
        if raw_rate is not None:
            rate_str = str(raw_rate).strip().lower()
            if not RATE_LIMIT_RE.match(rate_str):
                raise PolicyValidationError(f"Rule {rule_id}: invalid rate_limit {raw_rate!r}")
            rate_limit = rate_str

        raw_exp = data.get("expires_at")
        expires_at: datetime | None = None
        if raw_exp is not None:
            try:
                expires_at = _parse_iso_utc(str(raw_exp))
            except ValueError as exc:
                raise PolicyValidationError(f"Rule {rule_id}: invalid expires_at {raw_exp!r}") from exc

        log_flag = data.get("log", False)
        if not isinstance(log_flag, bool):
            raise PolicyValidationError(f"Rule {rule_id}: log must be boolean")

        comment = str(data.get("comment", "")).strip()
        if not SAFE_COMMENT_RE.match(comment):
            raise PolicyValidationError(f"Rule {rule_id}: comment contains disallowed characters")

        return cls(
            rule_id=rule_id,
            action=action,
            direction=direction,
            protocol=protocol,
            src_cidr=src_cidr,
            dst_cidr=dst_cidr,
            dst_port=dst_port,
            rate_limit=rate_limit,
            expires_at=expires_at,
            log=log_flag,
            comment=comment,
        )

    def match_key(self) -> tuple[str, str, str, str, int | None]:
        return (self.direction, self.protocol, self.src_cidr, self.dst_cidr, self.dst_port)

    def is_expired(self, now: datetime) -> bool:
        return self.expires_at is not None and self.expires_at <= now


@dataclass(frozen=True)
class PolicyDocument:
    policy_id: str
    version: str
    default_forward_policy: str = "drop"
    description: str = ""
    rules: tuple[FirewallRule, ...] = field(default_factory=tuple)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "PolicyDocument":
        if not isinstance(data, dict):
            raise PolicyValidationError("Policy payload must be a JSON object")

        policy_id = str(data.get("policy_id", "")).strip()
        version = str(data.get("version", "")).strip()
        if not SAFE_ID_RE.match(policy_id):
            raise PolicyValidationError(f"Invalid policy_id: {policy_id!r}")
        if not SAFE_ID_RE.match(version):
            raise PolicyValidationError(f"Invalid version: {version!r}")

        default_fwd = str(data.get("default_forward_policy", "drop")).strip().lower()
        if default_fwd not in {"drop", "accept"}:
            raise PolicyValidationError(f"Invalid default_forward_policy: {default_fwd!r}")

        description = str(data.get("description", "")).strip()
        if not SAFE_COMMENT_RE.match(description):
            raise PolicyValidationError("Policy description contains disallowed characters")

        raw_rules = data.get("rules")
        if not isinstance(raw_rules, list):
            raise PolicyValidationError("Policy 'rules' must be a list")

        rules: list[FirewallRule] = []
        seen_ids: set[str] = set()
        seen_matches: dict[tuple[str, str, str, str, int | None], FirewallRule] = {}

        for item in raw_rules:
            rule = FirewallRule.from_dict(item)
            if rule.rule_id in seen_ids:
                raise PolicyValidationError(f"Duplicate rule_id: {rule.rule_id}")
            seen_ids.add(rule.rule_id)

            key = rule.match_key()
            existing = seen_matches.get(key)
            if existing is not None:
                if existing.action != rule.action:
                    raise PolicyValidationError(
                        f"Conflicting rules {existing.rule_id} ({existing.action}) and "
                        f"{rule.rule_id} ({rule.action}) for {key}"
                    )
                raise PolicyValidationError(
                    f"Duplicate match criteria between {existing.rule_id} and {rule.rule_id}"
                )
            seen_matches[key] = rule
            rules.append(rule)

        return cls(
            policy_id=policy_id,
            version=version,
            default_forward_policy=default_fwd,
            description=description,
            rules=tuple(rules),
        )


def _render_rule(rule: FirewallRule) -> str:
    parts: list[str] = [f"ip saddr {rule.src_cidr}", f"ip daddr {rule.dst_cidr}"]
    if rule.protocol == "icmp":
        parts.append("icmp type echo-request")
    elif rule.dst_port is not None:
        parts.append(f"{rule.protocol} dport {rule.dst_port}")
    else:
        parts.append(f"ip protocol {rule.protocol}")

    if rule.rate_limit:
        parts.append(f"limit rate {rule.rate_limit}")

    if rule.log:
        parts.append(f'log prefix "AI-NGFW-{rule.rule_id}: "')

    parts.append("counter")
    parts.append(rule.action)
    if rule.comment:
        parts.append(f'comment "{rule.comment}"')
    return "        " + " ".join(parts)


def compile_nftables(
    policy: PolicyDocument,
    now: datetime | None = None,
    reject_all_expired: bool = False,
) -> tuple[str, list[str]]:
    """Compile a validated PolicyDocument into a safe nftables ruleset.

    Returns (nft_script, skipped_expired_rule_ids).
    """
    current_time = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    input_lines: list[str] = []
    forward_lines: list[str] = []
    skipped_expired: list[str] = []

    for rule in policy.rules:
        if rule.is_expired(current_time):
            if reject_all_expired:
                raise PolicyValidationError(f"Rule {rule.rule_id} is already expired ({rule.expires_at})")
            skipped_expired.append(rule.rule_id)
            continue
        rendered = _render_rule(rule)
        if rule.direction == "input":
            input_lines.append(rendered)
        else:
            forward_lines.append(rendered)

    lines = [
        "#!/usr/sbin/nft -f",
        f"# Compiled by AI-NGFW policy-engine | policy={policy.policy_id} version={policy.version}",
        "flush ruleset",
        "",
        "table inet ai_ngfw_filter {",
        "    chain input {",
        "        type filter hook input priority 0; policy drop;",
        '        iifname "lo" accept',
        "        ct state established,related accept",
        "        ct state invalid drop",
        "        icmp type echo-request limit rate 5/second accept",
        *input_lines,
        "    }",
        "",
        "    chain forward {",
        f"        type filter hook forward priority 0; policy {policy.default_forward_policy};",
        "        ct state established,related accept",
        "        ct state invalid drop",
        *forward_lines,
        '        log prefix "AI-NGFW-FWD-DROP: " flags all counter drop',
        "    }",
        "",
        "    chain output {",
        "        type filter hook output priority 0; policy accept;",
        "    }",
        "}",
        "",
    ]
    return "\n".join(lines), skipped_expired

