"""Gateway agent CLI for validating, applying, and rolling back nftables policies."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

_POLICY_ENGINE_ROOT = Path(os.environ.get("AI_NGFW_POLICY_ENGINE_DIR", "/opt/ai-ngfw/policy-engine"))
_ROLLBACK_DIR = str(_POLICY_ENGINE_ROOT / "rollback")
if _ROLLBACK_DIR not in sys.path:
    sys.path.insert(0, _ROLLBACK_DIR)

from deployer import DeploymentError, PolicyDeployer  # noqa: E402
from integrity import PolicyIntegrityError  # noqa: E402
from policy_schema import PolicyValidationError  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description="AI-NGFW Gateway Policy Applier")
    parser.add_argument("--state-dir", type=Path, default=Path("/var/lib/ai-ngfw/policy"))
    parser.add_argument("--fallback-nft", type=Path, default=Path("/etc/nftables/baseline.nft"))

    sub = parser.add_subparsers(dest="command", required=True)
    deploy_cmd = sub.add_parser("deploy", help="Validate, stage, and apply a JSON policy file")
    deploy_cmd.add_argument("policy_file", type=Path)
    deploy_cmd.add_argument("--require-signature", action="store_true")

    sub.add_parser("rollback", help="Roll back to the last known-good policy")
    sub.add_parser("status", help="Show active and known-good policy state")

    args = parser.parse_args()
    deployer = PolicyDeployer(state_dir=args.state_dir, fallback_nft=args.fallback_nft)

    if args.command == "status":
        deployer.bootstrap_baseline()
        print(deployer.metadata_file.read_text(encoding="utf-8"))
        return 0

    if args.command == "rollback":
        try:
            result = deployer.rollback()
            print(json.dumps(result, indent=2))
            return 0
        except DeploymentError as exc:
            print(json.dumps({"status": "error", "error": str(exc)}, indent=2), file=sys.stderr)
            return 1

    # deploy
    try:
        payload = json.loads(args.policy_file.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(json.dumps({"status": "rejected", "error": f"Cannot parse policy file: {exc}"}), file=sys.stderr)
        return 2

    key: bytes | None = None
    if args.require_signature:
        raw_key = os.environ.get("AI_NGFW_POLICY_HMAC_KEY", "")
        if not raw_key:
            print(json.dumps({"status": "rejected", "error": "AI_NGFW_POLICY_HMAC_KEY is not set"}), file=sys.stderr)
            return 2
        key = raw_key.encode("utf-8")

    try:
        result = deployer.deploy_policy(payload, signing_key=key)
        print(json.dumps(result, indent=2))
        return 0
    except (PolicyIntegrityError, PolicyValidationError, DeploymentError) as exc:
        print(json.dumps({"status": "rejected", "error": str(exc)}, indent=2), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

