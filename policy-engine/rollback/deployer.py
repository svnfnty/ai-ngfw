"""Staged nftables policy deployment, known-good backup, audit logging, and rollback."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

_ENGINE_ROOT = Path(__file__).resolve().parents[1]
for _sub in ("validation", "signing"):
    _sub_path = str(_ENGINE_ROOT / _sub)
    if _sub_path not in sys.path:
        sys.path.insert(0, _sub_path)

from integrity import PolicyIntegrityError, policy_sha256, verify_policy_bundle  # noqa: E402
from policy_schema import PolicyDocument, PolicyValidationError, compile_nftables  # noqa: E402


class DeploymentError(RuntimeError):
    """Raised when nftables dry-run check, apply, or rollback fails."""


@dataclass(frozen=True)
class CommandResult:
    returncode: int
    stdout: str
    stderr: str


NftRunner = Callable[[list[str]], CommandResult]


def default_nft_runner(args: list[str]) -> CommandResult:
    proc = subprocess.run(["nft", *args], capture_output=True, text=True, check=False)
    return CommandResult(returncode=proc.returncode, stdout=proc.stdout, stderr=proc.stderr)


class PolicyDeployer:
    """Manages staged validation, atomic apply, versioned backups, and rollback."""

    def __init__(
        self,
        state_dir: Path,
        fallback_nft: Path,
        runner: NftRunner = default_nft_runner,
    ) -> None:
        self.state_dir = state_dir
        self.fallback_nft = fallback_nft
        self.runner = runner
        self.staged_dir = state_dir / "staged"
        self.history_dir = state_dir / "history"
        self.active_nft = state_dir / "active.nft"
        self.known_good_nft = state_dir / "known_good.nft"
        self.metadata_file = state_dir / "state.json"
        self.audit_log = state_dir / "audit.jsonl"

        self.staged_dir.mkdir(parents=True, exist_ok=True)
        self.history_dir.mkdir(parents=True, exist_ok=True)

    def _append_audit(self, event: str, **details: Any) -> None:
        entry = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event": event,
            **details,
        }
        with self.audit_log.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(entry, sort_keys=True) + "\n")

    def _load_state(self) -> dict[str, Any]:
        if not self.metadata_file.exists():
            return {"active": None, "known_good": None}
        return json.loads(self.metadata_file.read_text(encoding="utf-8"))

    def _save_state(self, state: dict[str, Any]) -> None:
        self.metadata_file.write_text(json.dumps(state, indent=2, sort_keys=True), encoding="utf-8")

    def _run_nft_check(self, nft_path: Path) -> None:
        res = self.runner(["-c", "-f", str(nft_path)])
        if res.returncode != 0:
            raise DeploymentError(f"nftables dry-run validation failed: {res.stderr.strip() or res.stdout.strip()}")

    def _run_nft_apply(self, nft_path: Path) -> None:
        res = self.runner(["-f", str(nft_path)])
        if res.returncode != 0:
            raise DeploymentError(f"nftables apply failed: {res.stderr.strip() or res.stdout.strip()}")

    def bootstrap_baseline(self) -> None:
        """Ensure a known-good baseline exists on disk before first deployment."""
        if not self.fallback_nft.exists():
            raise DeploymentError(f"Fallback baseline ruleset missing: {self.fallback_nft}")
        if not self.active_nft.exists():
            shutil.copy2(self.fallback_nft, self.active_nft)
        if not self.known_good_nft.exists():
            shutil.copy2(self.active_nft, self.known_good_nft)
        state = self._load_state()
        if state.get("active") is None:
            state["active"] = {"policy_id": "baseline", "version": "0.0.0", "file": str(self.active_nft)}
        if state.get("known_good") is None:
            state["known_good"] = {"policy_id": "baseline", "version": "0.0.0", "file": str(self.known_good_nft)}
        self._save_state(state)

    def deploy_policy(
        self,
        payload: dict[str, Any],
        signing_key: bytes | None = None,
        now: datetime | None = None,
        reject_all_expired: bool = False,
    ) -> dict[str, Any]:
        """Validate, compile, dry-run, backup current active policy, and apply."""
        self.bootstrap_baseline()

        try:
            if signing_key is not None:
                policy_dict = verify_policy_bundle(payload, signing_key)
            else:
                policy_dict = payload.get("policy", payload) if isinstance(payload, dict) and "policy" in payload else payload
            policy = PolicyDocument.from_dict(policy_dict)
            compiled_nft, skipped_expired = compile_nftables(
                policy,
                now=now,
                reject_all_expired=reject_all_expired,
            )
        except (PolicyIntegrityError, PolicyValidationError) as exc:
            self._append_audit("deploy_rejected", reason=str(exc))
            raise

        digest = policy_sha256(policy_dict)
        staged_path = self.staged_dir / f"{policy.policy_id}-{policy.version}.nft"
        staged_path.write_text(compiled_nft, encoding="utf-8")

        try:
            self._run_nft_check(staged_path)
        except DeploymentError as exc:
            self._append_audit(
                "deploy_dry_run_failed",
                policy_id=policy.policy_id,
                version=policy.version,
                sha256=digest,
                reason=str(exc),
            )
            raise

        state = self._load_state()
        previous_active = state.get("active")
        if self.active_nft.exists():
            shutil.copy2(self.active_nft, self.known_good_nft)
            if previous_active:
                prev_copy = self.history_dir / f"{previous_active['policy_id']}-{previous_active['version']}.nft"
                shutil.copy2(self.active_nft, prev_copy)
                state["known_good"] = {
                    "policy_id": previous_active["policy_id"],
                    "version": previous_active["version"],
                    "file": str(self.known_good_nft),
                }

        try:
            self._run_nft_apply(staged_path)
        except DeploymentError as exc:
            # Attempt automatic rollback to known_good.nft
            rollback_target = self.known_good_nft if self.known_good_nft.exists() else self.fallback_nft
            try:
                self._run_nft_apply(rollback_target)
                self._append_audit(
                    "deploy_failed_auto_rolled_back",
                    policy_id=policy.policy_id,
                    version=policy.version,
                    reason=str(exc),
                    restored=str(rollback_target),
                )
            except DeploymentError as rb_exc:
                self._append_audit(
                    "deploy_and_rollback_failed",
                    policy_id=policy.policy_id,
                    version=policy.version,
                    reason=str(exc),
                    rollback_reason=str(rb_exc),
                )
            raise

        versioned_active = self.history_dir / f"{policy.policy_id}-{policy.version}.nft"
        shutil.copy2(staged_path, versioned_active)
        shutil.copy2(staged_path, self.active_nft)

        state["active"] = {
            "policy_id": policy.policy_id,
            "version": policy.version,
            "sha256": digest,
            "file": str(versioned_active),
        }
        self._save_state(state)
        self._append_audit(
            "deploy_succeeded",
            policy_id=policy.policy_id,
            version=policy.version,
            sha256=digest,
            skipped_expired=skipped_expired,
        )
        return {
            "status": "applied",
            "policy_id": policy.policy_id,
            "version": policy.version,
            "sha256": digest,
            "skipped_expired": skipped_expired,
            "previous_known_good": state.get("known_good"),
        }

    def rollback(self) -> dict[str, Any]:
        """Roll back to the last known-good ruleset (or fallback baseline)."""
        self.bootstrap_baseline()
        state = self._load_state()
        target = self.known_good_nft if self.known_good_nft.exists() else self.fallback_nft

        self._run_nft_check(target)
        self._run_nft_apply(target)
        shutil.copy2(target, self.active_nft)

        restored_meta = state.get("known_good") or {"policy_id": "baseline", "version": "0.0.0", "file": str(target)}
        previous_active = state.get("active")
        state["active"] = restored_meta
        self._save_state(state)
        self._append_audit(
            "rollback_succeeded",
            restored_policy_id=restored_meta.get("policy_id"),
            restored_version=restored_meta.get("version"),
            rolled_back_from=previous_active,
        )
        return {
            "status": "rolled_back",
            "active": restored_meta,
        }

