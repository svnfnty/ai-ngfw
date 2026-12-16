# PCAP Manifest

| File | Source | Protocol Mix | SHA-256 | Notes |
|---|---|---|---|---|
| `sample.pcap` | Synthetic (`generate_sample_pcap.py`, 1001 bytes, 11 packets) | ICMP echo, UDP DNS (`test.ai-ngfw.lab`), TCP HTTP (`GET /health`) | `021c9e2cb66b9b758ad27cd2de44109f7d740d37fe99905e5e503e8c0a5ae098` | Authorized baseline capture for `v0.1.0` |

## Milestone v0.1.0 Verified Sensor Output Summary

Processed `sample.pcap` with Suricata (`8.0.9 RELEASE`) and Zeek (`zeek/zeek:latest`) via `event-processing/collector/compare_sensors.py`:

- **Suricata (`eve.json`):** 11 records (`alert`: 4, `flow`: 3, `http`: 1, `dns`: 1, `fileinfo`: 1, `stats`: 1), 0 malformed lines. Fired all 4 lab rules (`AI-NGFW LAB ICMP Echo Request`, `AI-NGFW LAB Test HTTP Probe`, `AI-NGFW LAB Suspicious User-Agent Simulation`, `AI-NGFW LAB Test Domain Lookup`).
- **Zeek (`*.log` JSON):** 7 records (`conn`: 3, `dns`: 1, `files`: 1, `http`: 1, `packet_filter`: 1), 0 malformed lines.
- **Comparison note:** TCP/HTTP and UDP/DNS 5-tuples match across both sensors; ICMP differs because Zeek encodes ICMP type/code in `id.orig_p`/`id.resp_p` while Suricata records `src_port`/`dest_port` as unset for ICMP.
