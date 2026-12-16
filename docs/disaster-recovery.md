# Disaster Recovery & Emergency Rollback Procedure (Phase 4)

## 1. Fail-Secure Design Principles

- **Default baseline on boot:** `gateway/routing/entrypoint.sh` validates and loads `gateway/nftables/baseline.nft` (`policy drop` on `input` and `forward`) before opening forwarding.
- **No AI or control-plane dependency:** If the LLM analyst, ML engine, or Laravel control plane is unavailable or compromised, the gateway continues enforcing its local `active.nft` / `known_good.nft` policy.
- **Strict pre-apply validation:** All dynamic policy updates pass `PolicyDocument.from_dict` (CIDR, port, protocol, rate-limit, conflict, and character allowlist checks), optional HMAC-SHA256 verification (`verify_policy_bundle`), and `nft -c -f` dry-run checks before `nft -f` is executed.

## 2. Automatic Rollback During Deployment

When `policy_applier.py deploy` runs:
1. Current `active.nft` is copied to `/var/lib/ai-ngfw/policy/known_good.nft` and archived under `history/`.
2. Candidate `.nft` is staged and checked with `nft -c -f`.
3. If `nft -f` fails during apply, `PolicyDeployer` immediately reapplies `known_good.nft` (or `/etc/nftables/baseline.nft` if missing) and records `deploy_failed_auto_rolled_back` in `/var/lib/ai-ngfw/policy/audit.jsonl`.

## 3. Manual Rollback

Inside the gateway container (or host VM):

```bash
python3 /usr/local/bin/policy_applier.py rollback
python3 /usr/local/bin/policy_applier.py status
```

## 4. Emergency Local Recovery (Isolated Lab)

- **Restore factory baseline ruleset immediately:**
  ```bash
  docker exec ai-ngfw-gateway nft -f /etc/nftables/baseline.nft
  ```
- **Inspect active kernel rules and drop counters:**
  ```bash
  docker exec ai-ngfw-gateway nft list ruleset
  ```
- **Shut down the entire virtual lab:**
  ```bash
  docker compose --profile phase2 down
  ```

