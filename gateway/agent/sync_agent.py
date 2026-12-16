"""AI-NGFW Gateway Sync Agent (Phase 9).

Connects securely to the centralized Laravel control plane (gateway token + optional mTLS),
pulls HMAC-signed policies, verifies & applies them atomically via PolicyDeployer,
ships telemetry, and continues enforcing last known-good policies during outages.
"""

from __future__ import annotations

import argparse
import json
import os
import ssl
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

_POLICY_ENGINE_ROOT = Path(os.environ.get("AI_NGFW_POLICY_ENGINE_DIR", "/opt/ai-ngfw/policy-engine"))
_ROLLBACK_DIR = str(_POLICY_ENGINE_ROOT / "rollback")
if _ROLLBACK_DIR not in sys.path:
    sys.path.insert(0, _ROLLBACK_DIR)

from deployer import DeploymentError, PolicyDeployer  # noqa: E402
from integrity import PolicyIntegrityError  # noqa: E402
from policy_schema import PolicyValidationError  # noqa: E402


@dataclass(frozen=True)
class SyncConfig:
    control_plane_url: str
    node_id: int
    gateway_token: str
    hmac_key: bytes
    state_dir: Path = Path("/var/lib/ai-ngfw/policy")
    fallback_nft: Path = Path("/etc/nftables/baseline.nft")
    ca_file: Path | None = None
    client_cert_file: Path | None = None
    client_key_file: Path | None = None
    timeout_sec: float = 5.0


HttpCallable = Callable[[str, str, dict[str, str], dict[str, Any] | None], tuple[int, dict[str, Any]]]


def build_ssl_context(cfg: SyncConfig) -> ssl.SSLContext | None:
    if not cfg.control_plane_url.lower().startswith("https://"):
        return None
    ctx = ssl.create_default_context(cafile=str(cfg.ca_file) if cfg.ca_file else None)
    if cfg.client_cert_file and cfg.client_key_file:
        ctx.load_cert_chain(certfile=str(cfg.client_cert_file), keyfile=str(cfg.client_key_file))
    return ctx


def make_urllib_transport(cfg: SyncConfig) -> HttpCallable:
    ssl_ctx = build_ssl_context(cfg)

    def _request(method: str, url: str, headers: dict[str, str], body: dict[str, Any] | None) -> tuple[int, dict[str, Any]]:
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(url=url, method=method, headers=headers, data=data)
        try:
            with urllib.request.urlopen(req, timeout=cfg.timeout_sec, context=ssl_ctx) as resp:
                raw = resp.read().decode("utf-8")
                return resp.status, (json.loads(raw) if raw else {})
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8", errors="replace")
            try:
                parsed = json.loads(raw)
            except json.JSONDecodeError:
                parsed = {"error": raw}
            return exc.code, parsed

    return _request


class GatewaySyncAgent:
    """Resilient sync loop keeping deterministic enforcement active across outages."""

    def __init__(
        self,
        cfg: SyncConfig,
        deployer: PolicyDeployer | None = None,
        transport: HttpCallable | None = None,
    ) -> None:
        self.cfg = cfg
        self.deployer = deployer or PolicyDeployer(state_dir=cfg.state_dir, fallback_nft=cfg.fallback_nft)
        self.deployer.bootstrap_baseline()
        self.transport = transport or make_urllib_transport(cfg)
        self.pending_events_file = cfg.state_dir / "pending_events.jsonl"
        self.outage_cycles = 0

    def _headers(self) -> dict[str, str]:
        return {
            "X-Gateway-Token": self.cfg.gateway_token,
            "Content-Type": "application/json",
            "Accept": "application/json",
        }

    def _active_meta(self) -> dict[str, Any]:
        state = json.loads(self.deployer.metadata_file.read_text(encoding="utf-8"))
        return state.get("active") or {}

    def queue_events(self, events: list[dict[str, Any]]) -> None:
        if not events:
            return
        with self.pending_events_file.open("a", encoding="utf-8") as handle:
            for ev in events:
                handle.write(json.dumps(ev) + "\n")

    def _flush_pending_events(self) -> int:
        if not self.pending_events_file.exists():
            return 0
        lines = [ln.strip() for ln in self.pending_events_file.read_text(encoding="utf-8").splitlines() if ln.strip()]
        if not lines:
            return 0
        events = [json.loads(ln) for ln in lines[:100]]
        base = self.cfg.control_plane_url.rstrip("/")
        status_code, _ = self.transport("POST", f"{base}/api/v1/gateway/events/ingest", self._headers(), {"events": events})
        if 200 <= status_code < 300:
            remaining = lines[100:]
            if remaining:
                self.pending_events_file.write_text("\n".join(remaining) + "\n", encoding="utf-8")
            else:
                self.pending_events_file.unlink(missing_ok=True)
            return len(events)
        return 0

    def sync_once(self) -> dict[str, Any]:
        base = self.cfg.control_plane_url.rstrip("/")
        active = self._active_meta()
        active_ver = str(active.get("version", "0.0.0"))

        try:
            # 1. Pull latest signed policy
            code, bundle = self.transport("GET", f"{base}/api/v1/gateway/policies/latest", self._headers(), None)
            if code >= 500:
                raise urllib.error.URLError(f"Control plane returned HTTP {code}")

            policy_action = "unchanged"
            if code == 200 and isinstance(bundle, dict) and "policy" in bundle:
                remote_sha = str((bundle.get("integrity") or {}).get("sha256", ""))
                remote_ver = str((bundle.get("policy") or {}).get("version", ""))
                if remote_sha != active.get("sha256") or remote_ver != active_ver:
                    try:
                        applied = self.deployer.deploy_policy(bundle, signing_key=self.cfg.hmac_key)
                        active_ver = applied["version"]
                        policy_action = f"updated:{active_ver}"
                    except (PolicyIntegrityError, PolicyValidationError, DeploymentError) as exc:
                        policy_action = f"rejected:{exc}"

            # 2. Report heartbeat with currently enforced version
            hb_code, _ = self.transport(
                "POST",
                f"{base}/api/v1/gateway/nodes/{self.cfg.node_id}/heartbeat",
                self._headers(),
                {"status": "online", "enforced_policy_version": active_ver},
            )
            if hb_code >= 500:
                raise urllib.error.URLError(f"Heartbeat returned HTTP {hb_code}")

            flushed = self._flush_pending_events()
            self.outage_cycles = 0
            return {
                "status": "synced",
                "enforced_policy_version": active_ver,
                "policy_action": policy_action,
                "flushed_events": flushed,
            }
        except (urllib.error.URLError, OSError, TimeoutError) as exc:
            self.outage_cycles += 1
            return {
                "status": "offline_resilient",
                "enforced_policy_version": active_ver,
                "outage_cycles": self.outage_cycles,
                "reason": str(exc),
            }


def main() -> int:
    parser = argparse.ArgumentParser(description="AI-NGFW Gateway Sync Agent")
    parser.add_argument("--control-plane-url", default=os.environ.get("AI_NGFW_CONTROL_PLANE_URL", "http://127.0.0.1:8080"))
    parser.add_argument("--node-id", type=int, default=int(os.environ.get("AI_NGFW_NODE_ID", "1")))
    parser.add_argument("--gateway-token", default=os.environ.get("AI_NGFW_GATEWAY_TOKEN", ""))
    parser.add_argument("--hmac-key", default=os.environ.get("AI_NGFW_POLICY_HMAC_KEY", "dev-lab-policy-signing-key"))
    parser.add_argument("--state-dir", type=Path, default=Path("/var/lib/ai-ngfw/policy"))
    parser.add_argument("--fallback-nft", type=Path, default=Path("/etc/nftables/baseline.nft"))
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--interval", type=int, default=15)
    args = parser.parse_args()

    if not args.gateway_token:
        print(json.dumps({"error": "AI_NGFW_GATEWAY_TOKEN is required"}), file=sys.stderr)
        return 2

    cfg = SyncConfig(
        control_plane_url=args.control_plane_url,
        node_id=args.node_id,
        gateway_token=args.gateway_token,
        hmac_key=args.hmac_key.encode("utf-8"),
        state_dir=args.state_dir,
        fallback_nft=args.fallback_nft,
    )
    agent = GatewaySyncAgent(cfg)

    while True:
        res = agent.sync_once()
        print(json.dumps(res), flush=True)
        if args.once:
            return 0
        time.sleep(args.interval)


if __name__ == "__main__":
    raise SystemExit(main())

