#!/usr/bin/env bash
# Provision an Ubuntu 24.04 Server VM as an AI-NGFW Cloud Gateway (Phase 9).
set -euo pipefail

echo "[1/4] Installing nftables, Suricata, Python3..."
sudo apt-get update
sudo apt-get install -y nftables suricata python3 curl

echo "[2/4] Enabling IPv4 forwarding..."
echo "net.ipv4.ip_forward=1" | sudo tee /etc/sysctl.d/99-ai-ngfw.conf >/dev/null
sudo sysctl --system >/dev/null

echo "[3/4] Installing fail-secure baseline nftables ruleset..."
sudo mkdir -p /etc/nftables /var/lib/ai-ngfw/policy /opt/ai-ngfw
sudo cp gateway/nftables/baseline.nft /etc/nftables/baseline.nft
sudo nft -c -f /etc/nftables/baseline.nft
sudo nft -f /etc/nftables/baseline.nft

echo "[4/4] Installing gateway agent systemd service..."
sudo cp -r policy-engine /opt/ai-ngfw/policy-engine
sudo cp gateway/agent/sync_agent.py /usr/local/bin/ai-ngfw-sync-agent.py
sudo chmod +x /usr/local/bin/ai-ngfw-sync-agent.py

cat <<'EOF' | sudo tee /etc/systemd/system/ai-ngfw-agent.service >/dev/null
[Unit]
Description=AI-NGFW Gateway Sync Agent
After=network-online.target nftables.service
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile=/etc/ai-ngfw/agent.env
ExecStart=/usr/bin/python3 /usr/local/bin/ai-ngfw-sync-agent.py --interval 15
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF

echo "Done. Populate /etc/ai-ngfw/agent.env with AI_NGFW_CONTROL_PLANE_URL, AI_NGFW_NODE_ID, AI_NGFW_GATEWAY_TOKEN, and AI_NGFW_POLICY_HMAC_KEY, then enable ai-ngfw-agent.service."

