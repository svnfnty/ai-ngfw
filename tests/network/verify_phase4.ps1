# Reproducible Phase 4 live gateway enforcement, validation, and rollback test.
$ErrorActionPreference = "Stop"

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
Set-Location $repoRoot

Write-Host "Starting Phase 2/4 isolated lab..."
docker compose --profile phase2 up -d --build | Out-Null
Start-Sleep -Seconds 4

try {
    Write-Host "[1/4] Deploying lab-baseline v0.3.1..."
    docker exec ai-ngfw-gateway python3 /usr/local/bin/policy_applier.py deploy /etc/nftables/templates/lab-v0.3.1.json | Out-Null
    $code80 = docker exec ai-ngfw-traffic-gen curl -s -o /dev/null -w "%{http_code}" --max-time 4 http://172.28.20.10/
    if ($code80 -ne "200") { throw "Expected HTTP 200 on port 80 after v0.3.1, got $code80" }

    $ErrorActionPreference = "Continue"
    docker exec ai-ngfw-traffic-gen curl -s -o /dev/null --max-time 2 http://172.28.20.10:8080/ 2>$null
    $exit8080 = $LASTEXITCODE
    $ErrorActionPreference = "Stop"
    if ($exit8080 -eq 0) { throw "Expected port 8080 to be blocked after v0.3.1" }
    Write-Host "  OK: port 80=200, port 8080 blocked"

    Write-Host "[2/4] Verifying schema rejection of invalid rule (icmp + dst_port)..."
    $badJson = @{
        policy_id = "bad-pol"
        version = "1.0.0"
        rules = @(@{
            rule_id = "bad-icmp"
            action = "accept"
            direction = "forward"
            protocol = "icmp"
            src_cidr = "172.28.10.0/24"
            dst_cidr = "172.28.20.0/24"
            dst_port = 80
        })
    } | ConvertTo-Json -Depth 4 -Compress
    $badJson | docker exec -i ai-ngfw-gateway sh -c "cat > /tmp/bad-policy.json"
    $ErrorActionPreference = "Continue"
    $badOut = docker exec ai-ngfw-gateway python3 /usr/local/bin/policy_applier.py deploy /tmp/bad-policy.json 2>&1
    $badExit = $LASTEXITCODE
    $ErrorActionPreference = "Stop"
    if ($badExit -eq 0 -or ($badOut -join "`n") -notmatch "dst_port is not valid for icmp") {
        throw "Expected schema validation error for icmp+dst_port, got exit=$badExit output=$badOut"
    }
    Write-Host "  OK: invalid schema rejected (exit=$badExit)"

    Write-Host "[3/4] Deploying lockdown v0.3.2 (blocks HTTP 80)..."
    docker exec ai-ngfw-gateway python3 /usr/local/bin/policy_applier.py deploy /etc/nftables/templates/lab-lockdown-v0.3.2.json | Out-Null
    $ErrorActionPreference = "Continue"
    docker exec ai-ngfw-traffic-gen curl -s -o /dev/null --max-time 2 http://172.28.20.10/ 2>$null
    $lockExit = $LASTEXITCODE
    $ErrorActionPreference = "Stop"
    if ($lockExit -eq 0) { throw "Expected port 80 to be blocked under lockdown v0.3.2" }
    Write-Host "  OK: port 80 blocked under lockdown v0.3.2"

    Write-Host "[4/4] Rolling back to v0.3.1..."
    docker exec ai-ngfw-gateway python3 /usr/local/bin/policy_applier.py rollback | Out-Null
    $codeAfterRb = docker exec ai-ngfw-traffic-gen curl -s -o /dev/null -w "%{http_code}" --max-time 4 http://172.28.20.10/
    if ($codeAfterRb -ne "200") { throw "Expected HTTP 200 after rollback, got $codeAfterRb" }
    Write-Host "  OK: port 80=200 restored after rollback"
}
finally {
    Write-Host "Tearing down isolated lab..."
    docker compose --profile phase2 down | Out-Null
}

Write-Host "Phase 4 live firewall verification PASSED."

