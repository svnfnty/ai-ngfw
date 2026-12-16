# Virtual Network Lab Topology (Phase 2)

## Isolated Network Segments

```text
[traffic-gen: 172.28.10.10]
            |
     (external_net: 172.28.10.0/24)
            |
[ai-ngfw-gateway: 172.28.10.2 / 172.28.20.2]  <-- nftables baseline.nft
            |
     (protected_net: 172.28.20.0/24, masquerade disabled)
            |
[web-app: 172.28.20.10:80]  (default route removed; returns via 172.28.20.2)
```

## Isolation & Recovery

- `protected_net` disables Docker IP masquerading (`com.docker.network.bridge.enable_ip_masquerade: "false"`) and `web-app` deletes its Docker default route (`route del default`) so return traffic to `172.28.10.0/24` is forced through `ai-ngfw-gateway` (`172.28.20.2`). *(Docker's `internal: true` bridge flag is avoided here because `br_netfilter` host isolation drops cross-subnet routed packets before they reach `web-app`.)*
- `gateway` validates `gateway/nftables/baseline.nft` with `nft -c` before applying `nft -f`.
- **Emergency recovery**:
  - Tear down the isolated lab cleanly: `docker compose --profile phase2 down`
  - Inspect active rules inside gateway: `docker exec ai-ngfw-gateway nft list ruleset`
  - Flush and restore baseline ruleset: `docker exec ai-ngfw-gateway nft -f /etc/nftables/baseline.nft`

## Connectivity Verification

Once the `phase2` profile is up (`docker compose --profile phase2 up -d --build`):

```bash
# Allowed: HTTP (port 80) to protected web-app via gateway -> HTTP/1.1 200 OK
docker exec ai-ngfw-traffic-gen curl -i http://172.28.20.10/

# Allowed: ICMP echo via gateway -> ttl=63 (1 routed hop), 0% packet loss
docker exec ai-ngfw-traffic-gen ping -c 2 -W 2 172.28.20.10

# Blocked by baseline.nft forward drop -> times out; AI-NGFW-FWD-DROP counter increments
docker exec ai-ngfw-traffic-gen curl --max-time 2 http://172.28.20.10:8080/
```
