"""Policy bundle canonical hashing and HMAC-SHA256 integrity verification."""

from __future__ import annotations

import hashlib
import hmac
import json
from typing import Any


class PolicyIntegrityError(ValueError):
    """Raised when a signed policy bundle fails digest or signature checks."""


def canonical_policy_bytes(policy_dict: dict[str, Any]) -> bytes:
    """Serialize a policy dict deterministically for hashing and signing."""
    return json.dumps(policy_dict, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def policy_sha256(policy_dict: dict[str, Any]) -> str:
    return hashlib.sha256(canonical_policy_bytes(policy_dict)).hexdigest()


def sign_policy_bundle(policy_dict: dict[str, Any], secret_key: bytes, signer: str = "control-plane") -> dict[str, Any]:
    if not secret_key:
        raise ValueError("secret_key must be non-empty")
    digest = policy_sha256(policy_dict)
    signature = hmac.new(secret_key, digest.encode("ascii"), hashlib.sha256).hexdigest()
    return {
        "policy": policy_dict,
        "integrity": {
            "alg": "hmac-sha256",
            "signer": signer,
            "sha256": digest,
            "signature": signature,
        },
    }


def verify_policy_bundle(bundle: dict[str, Any], secret_key: bytes) -> dict[str, Any]:
    if not isinstance(bundle, dict) or "policy" not in bundle or "integrity" not in bundle:
        raise PolicyIntegrityError("Signed bundle must contain 'policy' and 'integrity'")

    policy_dict = bundle["policy"]
    integrity = bundle["integrity"]
    if not isinstance(policy_dict, dict) or not isinstance(integrity, dict):
        raise PolicyIntegrityError("Malformed 'policy' or 'integrity' block")

    if integrity.get("alg") != "hmac-sha256":
        raise PolicyIntegrityError(f"Unsupported integrity algorithm: {integrity.get('alg')!r}")

    expected_digest = policy_sha256(policy_dict)
    actual_digest = str(integrity.get("sha256", ""))
    if not hmac.compare_digest(expected_digest, actual_digest):
        raise PolicyIntegrityError("Policy SHA-256 digest mismatch")

    expected_sig = hmac.new(secret_key, expected_digest.encode("ascii"), hashlib.sha256).hexdigest()
    actual_sig = str(integrity.get("signature", ""))
    if not hmac.compare_digest(expected_sig, actual_sig):
        raise PolicyIntegrityError("Policy HMAC signature verification failed")

    return policy_dict

