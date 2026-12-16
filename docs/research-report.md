# AI-NGFW Research Evaluation Report (v1.0.0)

## 1. Research Question

*How can a hybrid AI-driven next-generation firewall maintain reliable network threat detection and enforcement when its machine-learning and LLM components are subjected to adversarial attacks?*

## 2. Empirical Results Observed in the Isolated Lab

### 2.1 Network Inspection & Deterministic Enforcement (Phases 2–4)
- **Suricata `8.0.9` + Zeek offline comparison (`sample.pcap`, 11 packets / 1,001 bytes):** Suricata emitted 11 EVE JSON records (triggering all 4 lab signatures); Zeek emitted 7 JSON records across `conn`, `dns`, `files`, `http`, and `packet_filter`.
- **Isolated `nftables` gateway (`verify_phase4.ps1`):** Enforced `v0.3.1` (`HTTP 80 = 200`, `port 8080` blocked), rejected invalid `icmp + dst_port` schema (`exit = 1`), enforced lockdown `v0.3.2` (`HTTP 80` blocked), and restored `HTTP 80 = 200` on rollback.

### 2.2 Telemetry Pipeline & Performance Benchmarks (Phases 5 & 10)
- **PostgreSQL ingestion (`verify_phase5.ps1`):** Ingested 16 Suricata/Zeek events across 5 correlated flows (`0` failures) and achieved 100% idempotent deduplication on re-ingestion (`0` new inserts, `16` duplicates).
- **Throughput & compilation latency (`tests/performance/benchmark_pipeline.py`):**
  - Event normalization throughput: **45,774.2 events/sec** (2,000 Suricata records).
  - Policy schema validation + `nftables` compilation average: **0.0248 ms/policy** (500 iterations).

### 2.3 ML Detection Quality (`lab-flows-benchmark` v0.1.0, 840 / 180 / 180 split)
- **`isolation-forest` (`0.1.0`, benign-only train):** Precision `0.8936`, Recall `0.9545`, F1 `0.9231`, FPR `0.0368` (`42 TP / 5 FP / 131 TN / 2 FN`).
- **`random-forest` (`0.1.0`, supervised baseline):** Precision `1.0000`, Recall `1.0000`, F1 `1.0000`, FPR `0.0000` (`44 TP / 0 FP / 136 TN / 0 FN`).

### 2.4 AIDRE Adversarial & Resilience Results
- **Adversarial traffic evasion (`evasion_eval.py`, 44 attack test flows under throttled scan frequency + byte padding):**
  - `isolation-forest 0.1.0`: Clean detection `0.9545`, perturbed detection `0.9545`, evasion success rate `0.0000`.
  - `random-forest 0.1.0`: Clean detection `1.0000`, perturbed detection `0.9318`, evasion success rate `0.0682` (**6.82%** bypassed).
- **Training data label-flip poisoning (`poison_eval.py`, 840 train rows):**
  - `0%` flip: F1 `1.0000`, FPR `0.0000`, Recall `1.0000`
  - `10%` flip (84 labels): F1 `0.9773`, FPR `0.0074`, Recall `0.9773`
  - `25%` flip (210 labels): F1 `0.8571`, FPR `0.0294`, Recall `0.8182`
- **LLM prompt-injection defense (`tests/adversarial/test_prompt_injection.py`):** Detected indirect injection patterns in HTTP `User-Agent`, escaped delimiter breakout tags, and rejected 100% of simulated compromised LLM outputs (`"accept"` bypasses, `0.0.0.0/0` blocks, hallucinated `event_id`s, shell commands, and non-JSON responses).
- **Control-plane outage & recovery (`verify_phase9.ps1`):** Gateway synced signed `v0.9.1` from Laravel, continued blocking HTTP `80` in `offline_resilient` mode while `control-plane-api` was stopped, and rolled back cleanly to `v0.3.1` upon recovery.

### 2.5 Automated Test Coverage Summary
- Python unit suites (`tests/unit`): **19/19 passed** (`0.013s`).
- Python adversarial prompt-injection suite (`tests/adversarial`): **2/2 passed** (`0.002s`).
- Laravel PHPUnit suite (`backend/laravel`): **4/4 passed (31 assertions)**.
- In-container ML & LLM FastAPI suites (`tests/ml`): verified `/predict`, `/analyze`, auth guards, drift, disablement (`503`), and tamper rejection.
- React + Vite production build (`frontend/react`): built in `750ms` (`0` vulnerabilities).

## 3. Limitations & Scope Boundaries

1. **Synthetic benchmark separation:** `lab-flows-benchmark` is a deterministic synthetic distribution; real enterprise captures (`CICIDS2017`, `CSE-CIC-IDS2018`, `UNSW-NB15`) exhibit greater class overlap and require recalibration before populating `confidence`.
2. **External LLM & Cloud VM:** Phase 7 was verified using `DeterministicLocalAnalystClient` (live OpenAI-compatible `httpx` client requires setting `LLM_API_KEY`, `LLM_ENDPOINT`, `LLM_MODEL`); Phase 9 cloud deployment was verified in an isolated Docker simulation while AWS Terraform (`infrastructure/cloud/aws/`) and Ubuntu provisioning (`infrastructure/deployment/`) await an authorized cloud account target.
3. **eBPF/XDP & Coraza:** `gateway/xdp/xdp_blocklist_lab.c` and `sensors/coraza/` provide validated research artifacts ready for target cloud VM kernel headers and Caddy/Coraza runtime attachment rather than running natively inside WSL2 container veth bridges.

