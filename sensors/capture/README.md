# Capture Directory

Place authorized offline PCAP files in `sensors/capture/pcaps/` (ignored by Git via `.gitignore`).
Sensor logs generated during offline replay are written under `sensors/capture/output/`.

## Milestone v0.1.0 Target

1. Download or capture an authorized sample PCAP as `sensors/capture/pcaps/sample.pcap`.
2. Record its SHA-256 hash and source in `sensors/capture/manifest.md`.
3. Run Suricata and Zeek offline against the same PCAP:
   ```bash
   docker compose --profile suricata run --rm suricata
   docker compose --profile zeek run --rm zeek
   ```
4. Compare `eve.json` and Zeek `conn.log` / protocol logs.

