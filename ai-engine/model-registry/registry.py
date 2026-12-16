"""Verified Model Registry Loader (enforces signature + SHA-256 verification before load)."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

_REPO_ROOT = Path(__file__).resolve().parents[2]
_INTEGRITY_DIR = str(_REPO_ROOT / "ai-defense" / "model-integrity")
if _INTEGRITY_DIR not in sys.path:
    sys.path.insert(0, _INTEGRITY_DIR)

from signing import ModelIntegrityError, verify_model_release  # noqa: E402


def load_verified_model(artifact_path: Path, signing_key: bytes) -> tuple[dict[str, Any], dict[str, Any]]:
    """Verify HMAC signature and SHA-256 hash before unpickling via joblib."""
    import joblib  # type: ignore[import-not-found]

    release_meta = verify_model_release(artifact_path, signing_key)
    bundle = joblib.load(artifact_path)
    if not isinstance(bundle, dict) or "estimator" not in bundle:
        raise ModelIntegrityError(f"Invalid model bundle structure in {artifact_path.name}")
    return bundle, release_meta

