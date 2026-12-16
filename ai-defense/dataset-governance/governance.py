"""AIDRE Dataset Governance: manifest schema, provenance approval, and leak-free splitting.

Implements Section 6.4 controls:
- Untrusted raw production events cannot directly enter training without approval.
- Datasets are hashed (SHA-256), validated for schema/quality, and split temporally/by flow.
"""

from __future__ import annotations

import csv
import hashlib
import json
import math
from dataclasses import dataclass
from pathlib import Path
from typing import Any


class DatasetGovernanceError(ValueError):
    """Raised when a dataset fails provenance, approval, or quality validation."""


@dataclass(frozen=True)
class DatasetManifest:
    dataset_id: str
    version: str
    source: str
    license_name: str
    approved: bool
    approved_by: str | None
    sha256: str
    row_count: int
    limitations: str


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65_536), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_dataset_manifest(csv_path: Path, manifest_path: Path) -> DatasetManifest:
    if not csv_path.exists():
        raise DatasetGovernanceError(f"Dataset CSV missing: {csv_path}")
    if not manifest_path.exists():
        raise DatasetGovernanceError(f"Dataset manifest missing: {manifest_path}")

    raw = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest = DatasetManifest(
        dataset_id=str(raw["dataset_id"]),
        version=str(raw["version"]),
        source=str(raw["source"]),
        license_name=str(raw["license"]),
        approved=bool(raw.get("approved", False)),
        approved_by=raw.get("approved_by"),
        sha256=str(raw["sha256"]),
        row_count=int(raw["row_count"]),
        limitations=str(raw.get("limitations", "")),
    )

    if not manifest.approved or not manifest.approved_by:
        raise DatasetGovernanceError(
            f"Dataset {manifest.dataset_id}:{manifest.version} lacks security approval"
        )

    actual_hash = sha256_file(csv_path)
    if actual_hash != manifest.sha256:
        raise DatasetGovernanceError(
            f"Dataset SHA-256 mismatch for {csv_path.name}: expected {manifest.sha256}, got {actual_hash}"
        )

    return manifest


def load_and_validate_csv(
    csv_path: Path,
    required_columns: tuple[str, ...],
    valid_labels: frozenset[str],
) -> list[dict[str, Any]]:
    """Load CSV rows, enforcing finite numeric checks and valid label values."""
    rows: list[dict[str, Any]] = []
    with csv_path.open("r", encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        if reader.fieldnames is None:
            raise DatasetGovernanceError("Empty CSV header")
        missing = [c for c in required_columns if c not in reader.fieldnames]
        if missing:
            raise DatasetGovernanceError(f"Missing required columns: {missing}")

        for idx, row in enumerate(reader, start=1):
            label = str(row.get("label", "")).strip().lower()
            if label not in valid_labels:
                raise DatasetGovernanceError(f"Row {idx}: invalid label {label!r}")
            for col in required_columns:
                if col in {"flow_id", "timestamp", "protocol", "label"}:
                    continue
                try:
                    val = float(row[col])
                except (TypeError, ValueError) as exc:
                    raise DatasetGovernanceError(f"Row {idx}: non-numeric {col}={row[col]!r}") from exc
                if not math.isfinite(val):
                    raise DatasetGovernanceError(f"Row {idx}: non-finite {col}={row[col]!r}")
                if col in {"duration_sec", "src_packets", "dst_packets", "src_bytes", "dst_bytes", "dst_port"} and val < 0:
                    raise DatasetGovernanceError(f"Row {idx}: negative {col}={val}")
            rows.append(dict(row))
    return rows


def temporal_flow_split(
    rows: list[dict[str, Any]],
    train_ratio: float = 0.7,
    val_ratio: float = 0.15,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    """Split rows strictly in chronological order without cross-split flow_id leakage."""
    if not (0.0 < train_ratio < 1.0 and 0.0 <= val_ratio < 1.0 and train_ratio + val_ratio < 1.0):
        raise ValueError("Invalid split ratios")

    ordered = sorted(rows, key=lambda r: (float(r["timestamp"]), str(r["flow_id"])))
    total = len(ordered)
    t_end = int(total * train_ratio)
    v_end = int(total * (train_ratio + val_ratio))

    train = ordered[:t_end]
    train_flows = {str(r["flow_id"]) for r in train}

    val = [r for r in ordered[t_end:v_end] if str(r["flow_id"]) not in train_flows]
    seen_flows = train_flows | {str(r["flow_id"]) for r in val}
    test = [r for r in ordered[v_end:] if str(r["flow_id"]) not in seen_flows]
    return train, val, test

