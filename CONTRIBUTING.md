# Contributing to AI-NGFW

## Repository Conventions

- Follow the phase structure and milestones defined in the project roadmap (`v0.1.0` through `v1.0.0`).
- Keep active WSL2 development files in the Linux filesystem (e.g., `~/projects/ai-ngfw`) when running heavy Docker/PCAP workloads for best I/O performance.
- Respect the 8 GB RAM constraint during Phase 1–5 local experiments: run only the services required for the current test profile.

## Workflow

1. Create a feature branch for each task or phase deliverable.
2. Include reproducible commands and sample outputs (without raw sensitive payloads or secrets) in documentation updates.
3. Add unit/integration or adversarial tests under `tests/` corresponding to the module changed.
4. Never commit large PCAP captures, raw datasets, or trained model weights directly to Git; track manifests under `datasets/manifests/` or `sensors/capture/`.

