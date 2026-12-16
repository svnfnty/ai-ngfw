# Virtual Network Lab Topology (Phase 2)

## Isolated Network Segments

```text
[traffic-gen: 172.28.10.10]
            |
     (external_net: 172.28.10.0/24)
            |
[ai-ngfw-gateway: 172.28.10.2 / 172.28.20.2]  <-- nftables baseline.nft
            |
     (protected_net: 172.28.20.0/24, internal: true)
            |
[web-app: 172.28.20.10:80]
```

## Isolation & Recovery

- `protected_net` uses `internal: true`, preventing direct external egress or host LAN exposure.
- `gateway` loads `gateway/nftables/baseline.nft` with `nft -c` syntax validation prior to applying `nft -f`.
- **Emergency recovery**:
  - Tear down the isolated lab cleanly: `docker compose --profile phase2 down`
  - Inspect active rules inside gateway: `docker exec ai-ngfw-gateway nft list ruleset`
  - Flush and restore baseline ruleset: `docker exec ai-ngfw-gateway nft -f /etc/nftables/baseline.nft`

## Connectivity Verification

Once the `phase2` profile is up:

```bash
# Allowed: HTTP to protected web-app via gateway
docker exec ai-ngfw-traffic-gen curl -i http://172.28.20.10/

# Blocked by baseline.nft forward drop: non-HTTP port (e.g., 8080)
docker exec ai-ngfw-traffic-gen curl --max-time 3 http://172.28.20.10:8080/
```

