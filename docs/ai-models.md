# Phase 6 ML Detection Models & Evaluation Report

## Pipeline & AIDRE Controls

1. **Dataset Governance (`ai-defense/dataset-governance/governance.py`):**
   - Requires approved manifest (`approved: true`, `approved_by`) and matching SHA-256 before loading CSVs.
   - Enforces chronological, flow-ID-disjoint train/validation/test splitting (`840 / 180 / 180` on the 1,200-row benchmark).
2. **Model Integrity (`ai-defense/model-integrity/signing.py` & `ai-engine/model-registry/registry.py`):**
   - Signs `.joblib` artifacts with SHA-256 + HMAC-SHA256 (`*.sig.json`) and verifies both before loading into FastAPI.
3. **API Security & Drift Monitoring:**
   - `/predict` and `/drift` require `X-API-Key`, enforce sliding-window rate limiting, expose `/admin/disable` containment (`503`), and track Z-score feature drift against training baselines.

## Baseline Benchmark Results (`lab-flows-benchmark` v0.1.0)

Dataset SHA-256: `1b4bfc3b944d39332f8c1be740f325d592e1d42e89f98e44c014ee5bde3cc06d` (1,200 rows; 840 train / 180 val / 180 test).

| Model | Version | Precision | Recall | F1 | FPR | Confusion (TP / FP / TN / FN) | Calibrated Confidence |
|---|---|---|---|---|---|---|---|
| `isolation-forest` (benign-only train) | `0.1.0` | `0.8936` | `0.9545` | `0.9231` | `0.0368` | `42 / 5 / 131 / 2` | `null` (uncalibrated anomaly score) |
| `random-forest` (supervised) | `0.1.0` | `1.0000` | `1.0000` | `1.0000` | `0.0000` | `44 / 0 / 136 / 0` | `null` (uncalibrated tree votes) |

## Documented Limitations

- The `lab-flows-benchmark` dataset is a deterministic synthetic distribution (`generate_benchmark_dataset.py`) built for reproducible pipeline verification; `Random Forest` scoring `1.0` reflects clear synthetic class separation and must not be extrapolated to production traffic.
- Real-world evaluation requires running the same governance and split pipeline against `CICIDS2017`, `CSE-CIC-IDS2018`, or `UNSW-NB15` and calibrating probabilities before populating `confidence`.
- Anomaly scores from `isolation-forest` are normalized relative to validation quantiles (`confidence: null`) and act strictly as advisory signals.

