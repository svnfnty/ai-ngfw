#!/bin/sh
set -eu

echo "[ai-ngfw-gateway] Enabling IPv4 forwarding..."
sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || true

if [ -f /etc/nftables/baseline.nft ]; then
  echo "[ai-ngfw-gateway] Validating baseline nftables ruleset..."
  nft -c -f /etc/nftables/baseline.nft
  echo "[ai-ngfw-gateway] Loading baseline nftables ruleset..."
  nft -f /etc/nftables/baseline.nft
fi

echo "[ai-ngfw-gateway] Interfaces:"
ip -brief addr

echo "[ai-ngfw-gateway] Ready. Tail wait loop active."
exec tail -f /dev/null

