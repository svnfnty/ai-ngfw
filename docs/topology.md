# Hosted App-WAF Flow and Optional Network Lab

## Hosted application path

The app WAF protects an HTTP(S) application as a reverse proxy. It does not route a private CIDR subnet through nftables:

```text
[Browser / Internet]
        |
        | HTTPS request
        v
[AI-NGFW app-waf] -- allowed requests --> [Protected app origin]
        |
        +-- blocked requests return a denial response here
        |
        +-- security events / selected flows --> [Laravel control-plane API + PostgreSQL]
                                                    |       |       |
                                                    |       |       +--> [LLM analyst]
                                                    |       +----------> [ML inference]
                                                    +------------------> [Operator dashboard]
```

The dashboard, database, ML service, and LLM analyst are outside the public app request path. The app WAF is the inline HTTP(S) reverse proxy; ML and LLM results are advisory. In `alerts` telemetry mode, only blocked or flagged requests and upstream errors are sent for live scoring.

## Optional Layer-3 Docker lab

This is a separate network-firewall experiment for local VM/Docker deployments. Its `172.28.x.x` addresses, nftables gateway, and web-app container do not describe the hosted app-WAF deployment above.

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
