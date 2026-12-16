# Dataset Manifests & Provenance Notes

## Candidate External Research Datasets (Phase 6)

| Dataset | Focus | Known Limitations |
|---|---|---|
| CICIDS2017 | Labeled enterprise flow features & PCAPs | Class imbalance, simulated background traffic artifacts, duplicate/NaN rows requiring cleaning |
| CSE-CIC-IDS2018 | AWS-based multi-day attack flows | Large volume; requires strict temporal/flow-level splitting to avoid host leakage |
| UNSW-NB15 | Synthetic + modern attack families | Fixed lab topology; feature distribution differs from cloud/container traffic |

## Local Reproducible Benchmark

Run `python3 datasets/preprocessing/generate_benchmark_dataset.py` to generate `datasets/processed/lab_flows_v0.1.0.csv` (gitignored) and verify its SHA-256 against `datasets/manifests/lab_flows_v0.1.0.manifest.json`.

