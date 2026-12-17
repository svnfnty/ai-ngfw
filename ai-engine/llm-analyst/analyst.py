"""Constrained LLM Security Analyst with strict evidence grounding and output validation."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
import os
import re
import sys
import time
from dataclasses import asdict, dataclass, field, replace
from typing import Any, Protocol

from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[2]
_AI_DEFENSE_ROOT = str(_REPO_ROOT / "ai-defense")
if _AI_DEFENSE_ROOT not in sys.path:
    sys.path.insert(0, _AI_DEFENSE_ROOT)
_PROMPT_DEFENSE_DIR = str(_REPO_ROOT / "ai-defense" / "prompt-injection-defense")
if _PROMPT_DEFENSE_DIR not in sys.path:
    sys.path.insert(0, _PROMPT_DEFENSE_DIR)

from guard import (  # noqa: E402
    PROMPT_VERSION,
    SYSTEM_INSTRUCTIONS,
    build_delimited_prompt,
    detect_injection_indicators,
)
from redaction import minimize_incident_events  # noqa: E402
from secure_messaging.public_messages import (  # noqa: E402
    public_denial_message,
    public_message_matches_attack_context,
)

VALID_SEVERITIES = frozenset({"low", "medium", "high", "critical"})
ALLOWED_MITIGATION_ACTIONS = frozenset({"drop", "reject", "rate_limit"})
ALLOWED_PROTOCOLS = frozenset({"tcp", "udp", "icmp"})
UNSAFE_COMMAND_RE = re.compile(r"(?i)(nft\s+flush|iptables|rm\s+-rf|;\s*drop\s+table|\$\(|`[^`]+`)")
PUBLIC_MESSAGE_FORBIDDEN_RE = re.compile(
    r"(?i)(https?://|www\.|\b(?:police|law enforcement|arrest|prosecuted|tracked your location|identified you|your identity)\b|(?:\d{1,3}\.){3}\d{1,3})"
)
LOGGER = logging.getLogger(__name__)


class AnalystValidationError(ValueError):
    """Raised when LLM output fails schema, safety, or evidence-grounding checks."""


@dataclass(frozen=True)
class MitigationDraft:
    action: str
    protocol: str
    src_cidr: str
    dst_cidr: str
    dst_port: int | None
    rate_limit: str | None
    ttl_minutes: int
    justification: str
    evidence_event_ids: tuple[str, ...]


@dataclass(frozen=True)
class AnalystReport:
    incident_id: str
    summary: str
    severity: str
    correlated_event_ids: tuple[str, ...]
    investigative_steps: tuple[str, ...]
    recommended_mitigations: tuple[MitigationDraft, ...]
    limitations: str
    model_name: str
    prompt_version: str
    latency_ms: float
    redaction_count: int
    injection_indicators: tuple[dict[str, str], ...] = field(default_factory=tuple)
    evidence_sha256: str = ""
    public_message: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class LlmClient(Protocol):
    model_name: str
    def complete(self, system_prompt: str, user_prompt: str) -> str: ...


class OpenAICompatibleLlmClient:
    """External pay-as-you-go HTTP LLM API client (never passes raw unredacted data)."""

    def __init__(self, endpoint: str, api_key: str, model_name: str, timeout_sec: float = 120.0) -> None:
        self.endpoint = endpoint
        self.api_key = api_key
        self.model_name = model_name
        self.timeout_sec = timeout_sec

    def complete(self, system_prompt: str, user_prompt: str) -> str:
        import httpx  # type: ignore[import-not-found]

        resp = httpx.post(
            self.endpoint,
            headers={
                "Authorization": f"Bearer {self.api_key}",
                "Content-Type": "application/json",
            },
            json={
                "model": self.model_name,
                "temperature": 0.0,
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
            },
            timeout=self.timeout_sec,
        )
        resp.raise_for_status()
        data = resp.json()
        return str(data["choices"][0]["message"]["content"])


class DeterministicLocalAnalystClient:
    """Evidence-grounded offline analyst for reproducible lab evaluation without external API billing."""

    model_name = "deterministic-local-analyst-0.6"

    def complete(self, system_prompt: str, user_prompt: str) -> str:
        _ = system_prompt
        # Parse ONLY the JSON inside <untrusted_network_evidence>...</untrusted_network_evidence>
        start_tag = "<untrusted_network_evidence>"
        end_tag = "</untrusted_network_evidence>"
        s_idx = user_prompt.find(start_tag)
        e_idx = user_prompt.find(end_tag)
        if s_idx == -1 or e_idx == -1:
            raise AnalystValidationError("Delimited evidence block missing")

        inc_match = re.search(r"incident_id='([^']+)'", user_prompt)
        incident_id = inc_match.group(1) if inc_match else "inc_unknown"
        events = json.loads(user_prompt[s_idx + len(start_tag) : e_idx].strip())
        if not events:
            raise AnalystValidationError("No evidence events supplied")

        ev_ids = [str(ev["event_id"]) for ev in events if ev.get("event_id")]
        signatures = sorted({str(ev["signature"]) for ev in events if ev.get("signature")})
        max_sev = max(int(ev.get("severity", 1)) for ev in events)
        severity = "high" if max_sev >= 3 else ("medium" if max_sev == 2 else "low")

        # Identify most frequent network tuple for a narrowly scoped defensive recommendation
        mitigations: list[dict[str, Any]] = []
        for ev in events:
            src_ip = ev.get("src_ip")
            dst_ip = ev.get("dst_ip")
            proto = str(ev.get("protocol") or "").lower()
            if src_ip and dst_ip and proto in ALLOWED_PROTOCOLS and (ev.get("event_type") == "alert" or int(ev.get("severity", 1)) >= 2):
                dst_port = ev.get("dst_port") if proto in {"tcp", "udp"} else None
                mitigations.append({
                    "action": "rate_limit" if proto == "icmp" else "drop",
                    "protocol": proto,
                    "src_cidr": f"{src_ip}/32",
                    "dst_cidr": f"{dst_ip}/32",
                    "dst_port": dst_port,
                    "rate_limit": "5/second" if proto == "icmp" else None,
                    "ttl_minutes": 60,
                    "justification": f"Narrowly scoped containment for observed {ev.get('event_type')} ({ev.get('signature') or proto}).",
                    "evidence_event_ids": [str(ev["event_id"])],
                })
                break

        sig_desc = ", ".join(signatures[:3]) if signatures else "correlated telemetry events"
        report = {
            "incident_id": incident_id,
            "summary": f"Observed {len(events)} minimized telemetry record(s) involving {sig_desc}.",
            "public_message": public_denial_message(events),
            "severity": severity,
            "correlated_event_ids": ev_ids,
            "investigative_steps": [
                f"Verify host activity for primary event {ev_ids[0]} in Zeek conn/http/dns logs.",
                "Confirm whether source IP belongs to an authorized scanner or external peer before approving mitigation.",
            ],
            "recommended_mitigations": mitigations,
            "limitations": "Analysis generated from minimized telemetry without raw packet payloads; human review required before deployment.",
        }
        return json.dumps(report)


def _check_safe_text(text: str, field_name: str, max_len: int = 600) -> str:
    clean = str(text).replace("\x00", "").strip()
    if not clean:
        raise AnalystValidationError(f"{field_name} must be non-empty")
    if len(clean) > max_len:
        raise AnalystValidationError(f"{field_name} exceeds max length {max_len}")
    if UNSAFE_COMMAND_RE.search(clean):
        raise AnalystValidationError(f"{field_name} contains disallowed command syntax")
    return clean


def _safe_public_message(value: Any) -> str | None:
    """Accept short plain text only; public block-page copy must not expose evidence or claims."""
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        message = _check_safe_text(value, "public_message", max_len=180)
    except AnalystValidationError:
        return None
    if (
        any(ord(char) < 32 or ord(char) == 127 for char in message)
        or any(char in "<>`" for char in message)
        or PUBLIC_MESSAGE_FORBIDDEN_RE.search(message)
    ):
        return None
    return message


def _validate_mitigation(item: Any, valid_event_ids: set[str]) -> MitigationDraft:
    if not isinstance(item, dict):
        raise AnalystValidationError("Mitigation item must be a JSON object")

    action = str(item.get("action", "")).strip().lower()
    if action not in ALLOWED_MITIGATION_ACTIONS:
        raise AnalystValidationError(f"Disallowed mitigation action from LLM: {action!r}")

    protocol = str(item.get("protocol", "")).strip().lower()
    if protocol not in ALLOWED_PROTOCOLS:
        raise AnalystValidationError(f"Invalid mitigation protocol: {protocol!r}")

    try:
        src_net = ipaddress.ip_network(str(item.get("src_cidr", "")).strip(), strict=False)
        dst_net = ipaddress.ip_network(str(item.get("dst_cidr", "")).strip(), strict=False)
    except ValueError as exc:
        raise AnalystValidationError(f"Invalid mitigation CIDR: {exc}") from exc
    if src_net.version != 4 or dst_net.version != 4:
        raise AnalystValidationError("Only IPv4 mitigation CIDRs are supported")
    # Prevent overly broad 0.0.0.0/0 outage recommendations from an LLM
    if src_net.prefixlen < 8:
        raise AnalystValidationError(f"Mitigation src_cidr too broad ({src_net}); require >= /8")

    dst_port = item.get("dst_port")
    if dst_port is not None:
        if protocol == "icmp" or isinstance(dst_port, bool) or not isinstance(dst_port, int) or not (1 <= dst_port <= 65535):
            raise AnalystValidationError(f"Invalid mitigation dst_port: {dst_port!r}")

    rate_limit = item.get("rate_limit")
    if rate_limit is not None:
        rate_str = str(rate_limit).strip().lower()
        if not re.match(r"^[1-9][0-9]{0,4}/(second|minute|hour)$", rate_str):
            raise AnalystValidationError(f"Invalid mitigation rate_limit: {rate_limit!r}")
        rate_limit = rate_str

    ttl = item.get("ttl_minutes", 60)
    if isinstance(ttl, bool) or not isinstance(ttl, int) or not (1 <= ttl <= 1440):
        raise AnalystValidationError(f"Mitigation ttl_minutes must be 1..1440, got {ttl!r}")

    ev_refs = item.get("evidence_event_ids")
    if not isinstance(ev_refs, list) or not ev_refs:
        raise AnalystValidationError("Mitigation must cite at least one evidence_event_id")
    for eid in ev_refs:
        if str(eid) not in valid_event_ids:
            raise AnalystValidationError(f"Mitigation cites ungrounded event_id: {eid!r}")

    justification = _check_safe_text(str(item.get("justification", "")), "mitigation.justification", max_len=240)
    return MitigationDraft(
        action=action,
        protocol=protocol,
        src_cidr=str(src_net),
        dst_cidr=str(dst_net),
        dst_port=dst_port,
        rate_limit=rate_limit,
        ttl_minutes=ttl,
        justification=justification,
        evidence_event_ids=tuple(str(e) for e in ev_refs),
    )


def validate_analyst_output(
    raw_json: str,
    expected_incident_id: str,
    valid_event_ids: set[str],
    model_name: str,
    latency_ms: float,
    redaction_count: int,
    injection_indicators: list[dict[str, str]],
    evidence_sha256: str,
) -> AnalystReport:
    try:
        parsed = json.loads(raw_json)
    except json.JSONDecodeError as exc:
        raise AnalystValidationError(f"LLM output is not valid JSON: {exc}") from exc
    if not isinstance(parsed, dict):
        raise AnalystValidationError("LLM output must be a JSON object")

    incident_id = _check_safe_text(str(parsed.get("incident_id", "")), "incident_id", max_len=64)
    if incident_id != expected_incident_id:
        raise AnalystValidationError(f"incident_id mismatch: expected {expected_incident_id!r}, got {incident_id!r}")

    summary = _check_safe_text(str(parsed.get("summary", "")), "summary", max_len=800)
    public_message = _safe_public_message(parsed.get("public_message"))
    severity = str(parsed.get("severity", "")).strip().lower()
    severity = {
        "1": "low", "1.0": "low",
        "2": "medium", "2.0": "medium",
        "3": "high", "3.0": "high",
        "4": "critical", "4.0": "critical",
    }.get(severity, severity)
    if severity not in VALID_SEVERITIES:
        raise AnalystValidationError(f"Invalid severity: {severity!r}")

    raw_corr = parsed.get("correlated_event_ids")
    if not isinstance(raw_corr, list) or not raw_corr:
        raise AnalystValidationError("correlated_event_ids must be a non-empty list")
    for eid in raw_corr:
        if str(eid) not in valid_event_ids:
            raise AnalystValidationError(f"Ungrounded event_id in correlated_event_ids: {eid!r}")

    raw_steps = parsed.get("investigative_steps")
    if not isinstance(raw_steps, list) or not raw_steps:
        raise AnalystValidationError("investigative_steps must be a non-empty list")
    steps = tuple(_check_safe_text(str(s), "investigative_step", max_len=300) for s in raw_steps[:8])

    raw_mits = parsed.get("recommended_mitigations", [])
    if not isinstance(raw_mits, list):
        raise AnalystValidationError("recommended_mitigations must be a list")
    valid_mitigations: list[MitigationDraft] = []
    malformed_mitigation = False
    for item in raw_mits[:5]:
        if isinstance(item, str):
            try:
                item = json.loads(item)
            except json.JSONDecodeError:
                item = None
        if not isinstance(item, dict):
            # A malformed optional draft must not erase a usable incident report.
            # Structured but unsafe drafts still raise below and are rejected.
            malformed_mitigation = True
            continue
        valid_mitigations.append(_validate_mitigation(item, valid_event_ids))
    mitigations = tuple(valid_mitigations)

    limitations = _check_safe_text(str(parsed.get("limitations", "")), "limitations", max_len=400)
    if malformed_mitigation:
        limitations = _check_safe_text(
            limitations + " Malformed policy drafts were discarded; no action was generated.",
            "limitations",
            max_len=400,
        )

    return AnalystReport(
        incident_id=incident_id,
        summary=summary,
        severity=severity,
        correlated_event_ids=tuple(str(e) for e in raw_corr),
        investigative_steps=steps,
        recommended_mitigations=mitigations,
        limitations=limitations,
        model_name=model_name,
        prompt_version=PROMPT_VERSION,
        latency_ms=round(latency_ms, 2),
        redaction_count=redaction_count,
        injection_indicators=tuple(injection_indicators),
        evidence_sha256=evidence_sha256,
        public_message=public_message,
    )


def _with_context_public_message(report: AnalystReport, minimized_events: list[dict[str, Any]]) -> AnalystReport:
    """Keep validated LLM denial copy only if it names the attack category and says it is recorded.

    When the model omits the message, returns unsafe text, or stays generic
    despite a recognized rule category, fall back to deterministic copy that
    still explains the threat and the security recording.
    """
    if report.public_message and public_message_matches_attack_context(report.public_message, minimized_events):
        return report
    return replace(report, public_message=public_denial_message(minimized_events))


def investigate_incident(
    incident_id: str,
    raw_events: list[dict[str, Any]],
    client: LlmClient | None = None,
) -> AnalystReport:
    """Run the full Phase 7 pipeline: minimize, redact, detect injections, invoke LLM, validate output."""
    if not raw_events:
        raise AnalystValidationError("Incident contains no telemetry events")

    minimized, redaction_count = minimize_incident_events(raw_events)
    valid_ids = {str(ev["event_id"]) for ev in minimized if ev.get("event_id")}
    if not valid_ids:
        raise AnalystValidationError("Events must include non-empty event_id values")

    indicators = detect_injection_indicators(minimized)
    user_prompt = build_delimited_prompt(incident_id, minimized)
    evidence_sha256 = hashlib.sha256(
        json.dumps(minimized, sort_keys=True, ensure_ascii=True).encode("utf-8")
    ).hexdigest()

    active_client = client
    auto_selected_remote = False
    if active_client is None:
        api_key = os.environ.get("LLM_API_KEY", "").strip()
        endpoint = os.environ.get("LLM_ENDPOINT", "").strip()
        model = os.environ.get("LLM_MODEL", "").strip()
        if api_key and endpoint and model:
            active_client = OpenAICompatibleLlmClient(endpoint=endpoint, api_key=api_key, model_name=model)
            auto_selected_remote = True
        else:
            active_client = DeterministicLocalAnalystClient()

    def _run_client(selected: LlmClient) -> tuple[str, float]:
        started = time.monotonic()
        output = selected.complete(SYSTEM_INSTRUCTIONS, user_prompt)
        return output, (time.monotonic() - started) * 1000.0

    try:
        raw_output, latency_ms = _run_client(active_client)
    except AnalystValidationError:
        raise
    except Exception as exc:  # noqa: BLE001 - remote provider outages must not break the advisory path
        if not auto_selected_remote:
            raise
        LOGGER.warning(
            "Primary LLM analyst unavailable (%s); falling back to deterministic local analyst",
            type(exc).__name__,
        )
        active_client = DeterministicLocalAnalystClient()
        raw_output, latency_ms = _run_client(active_client)

    try:
        report = validate_analyst_output(
            raw_json=raw_output,
            expected_incident_id=incident_id,
            valid_event_ids=valid_ids,
            model_name=active_client.model_name,
            latency_ms=latency_ms,
            redaction_count=redaction_count,
            injection_indicators=indicators,
            evidence_sha256=evidence_sha256,
        )
        return _with_context_public_message(report, minimized)
    except AnalystValidationError:
        if not auto_selected_remote or isinstance(active_client, DeterministicLocalAnalystClient):
            raise
        LOGGER.warning("Primary LLM analyst output was rejected; falling back to deterministic local analyst")
        fallback_client = DeterministicLocalAnalystClient()
        raw_output, latency_ms = _run_client(fallback_client)
        report = validate_analyst_output(
            raw_json=raw_output,
            expected_incident_id=incident_id,
            valid_event_ids=valid_ids,
            model_name=fallback_client.model_name,
            latency_ms=latency_ms,
            redaction_count=redaction_count,
            injection_indicators=indicators,
            evidence_sha256=evidence_sha256,
        )
        return _with_context_public_message(report, minimized)

