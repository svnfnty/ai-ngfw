"""AIDRE Model Integrity: SHA-256 hashing and HMAC-SHA256 verification before model load."""

from __future__ import annotations

import hashlib
import hmac
import json
from pathlib import Path
from typing import Any


class ModelIntegrityError(ValueError):
    """Raised when a model artifact or manifest fails cryptographic verification."""


def hash_bytes_sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def hash_file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65_536), b""):
            h.update(chunk)
    return h.hexdigest()


def sign_model_release(
    artifact_path: Path,
    metadata: dict[str, Any],
    signing_key: bytes,
) -> dict[str, Any]:
    if not signing_key:
        raise ValueError("signing_key must be non-empty")
    if not artifact_path.exists():
        raise ModelIntegrityError(f"Model artifact not found: {artifact_path}")

    artifact_sha256 = hash_file_sha256(artifact_path)
    payload = {
        **metadata,
        "artifact_file": artifact_path.name,
        "artifact_sha256": artifact_sha256,
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    signature = hmac.new(signing_key, canonical, hashlib.sha256).hexdigest()

    release = {
        "release": payload,
        "signature": {
            "alg": "hmac-sha256",
            "value": signature,
        },
    }
    sig_path = artifact_path.with_suffix(artifact_path.suffix + ".sig.json")
    sig_path.write_text(json.dumps(release, indent=2, sort_keys=True), encoding="utf-8")
    return release


def verify_model_bytes(artifact_bytes: bytes, sig_path: Path, signing_key: bytes) -> dict[str, Any]:
    """Verify HMAC signature and SHA-256 hash against an in-memory artifact buffer."""
    if not sig_path.exists():
        raise ModelIntegrityError(f"Model signature manifest missing: {sig_path}")

    raw = json.loads(sig_path.read_text(encoding="utf-8"))
    release = raw.get("release")
    sig = raw.get("signature")
    if not isinstance(release, dict) or not isinstance(sig, dict):
        raise ModelIntegrityError("Malformed signature manifest")
    if sig.get("alg") != "hmac-sha256":
        raise ModelIntegrityError(f"Unsupported signature algorithm: {sig.get('alg')!r}")

    canonical = json.dumps(release, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    expected_sig = hmac.new(signing_key, canonical, hashlib.sha256).hexdigest()
    actual_sig = str(sig.get("value", ""))
    if not hmac.compare_digest(expected_sig, actual_sig):
        raise ModelIntegrityError("Model signature verification failed")

    actual_hash = hash_bytes_sha256(artifact_bytes)
    expected_hash = str(release.get("artifact_sha256", ""))
    if not hmac.compare_digest(expected_hash, actual_hash):
        raise ModelIntegrityError(
            f"Model artifact SHA-256 mismatch: expected {expected_hash}, got {actual_hash}"
        )

    return release


def verify_model_release(artifact_path: Path, signing_key: bytes) -> dict[str, Any]:
    sig_path = artifact_path.with_suffix(artifact_path.suffix + ".sig.json")
    if not artifact_path.exists():
        raise ModelIntegrityError(f"Model artifact missing: {artifact_path}")
    return verify_model_bytes(artifact_path.read_bytes(), sig_path, signing_key)

