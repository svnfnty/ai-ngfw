# Cloud Gateway Deployment Guide (Phase 9)

## Target Cloud Architecture

- **Public subnet (`10.50.10.0/24`):** Hosts the gateway's external NIC (`eth0`, `source_dest_check = false`) with SSH restricted to `var.admin_ssh_cidr`.
- **Private subnet (`10.50.20.0/24`):** Default route (`0.0.0.0/0`) points to the gateway's private NIC (`eth1`, `10.50.20.10`), forcing all ingress/egress for the authorized test application (`10.50.20.50`) through `nftables` and Suricata/Zeek.
- **Control plane connection:** Gateway agent authenticates with a scoped `X-Gateway-Token` (plus optional mTLS certificates via `infrastructure/deployment/gen-mtls-certs.sh`) and verifies HMAC-SHA256 policy signatures before running `nft -c -f` and `nft -f`.

## Provisioning Steps

1. Deploy cloud networking & VMs with Terraform:
   ```bash
   cd infrastructure/cloud/aws
   terraform init
   terraform apply -var="ubuntu_ami_id=ami-xxxx" -var="admin_ssh_cidr=YOUR_IP/32" -var="ssh_key_name=YOUR_KEY"
   ```
2. On the gateway VM, run `infrastructure/deployment/provision-gateway.sh` to configure `nftables`, Suricata, IP forwarding, and `ai-ngfw-agent.service`.
3. Register the node in the Control Plane (`POST /api/v1/nodes/register`) and place the issued `gateway_token` into `/etc/ai-ngfw/agent.env`.

## Outage Resilience & Rollback

- If the control plane goes offline, `sync_agent.py` transitions to `offline_resilient`, preserves the local `active.nft` / `known_good.nft` ruleset, and buffers telemetry in `pending_events.jsonl` until connectivity returns.
- If a policy fails HMAC verification or `nft -c`, the gateway rejects the update and keeps enforcing `known_good.nft`.

## Estimated Lab Cost (Single Region)

- Gateway VM (`t3.small`, 2 vCPU / 2 GB RAM): ~$15/month on-demand (or ~$0.02/hr for temporary test sessions).
- Authorized Test App (`t3.micro`): ~$7.50/month on-demand (or ~$0.01/hr).
- Destroy resources immediately after lab experiments with `terraform destroy`.

