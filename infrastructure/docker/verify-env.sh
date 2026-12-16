#!/usr/bin/env bash
set -euo pipefail

echo "=== AI-NGFW Phase 1 Environment Check (WSL2 / Linux) ==="

for cmd in git docker python3 curl jq; do
  if command -v "$cmd" >/dev/null 2>&1; then
    printf "[OK] %-10s %s\n" "$cmd" "$("$cmd" --version 2>&1 | head -n 1)"
  else
    printf "[MISSING] %s\n" "$cmd"
  fi
done

if docker compose version >/dev/null 2>&1; then
  printf "[OK] %-10s %s\n" "compose" "$(docker compose version)"
else
  printf "[MISSING] docker compose\n"
fi

echo ""
echo "Memory overview:"
free -h || true

