# Reproducible Phase 9 integration test:
# Live signed policy sync from Laravel control plane to ai-ngfw-gateway + control-plane outage resilience + rollback.
$ErrorActionPreference = "Stop"

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
Set-Location $repoRoot

function Get-DotEnvValue([string]$key) {
    $line = Select-String -Path (Join-Path $repoRoot ".env") -Pattern "^$key=(.*)$" | Select-Object -First 1
    if (-not $line) { throw "Missing $key in .env" }
    return $line.Matches[0].Groups[1].Value.Trim().Trim("'").Trim('"')
}
$adminEmail = Get-DotEnvValue "AI_NGFW_ADMIN_EMAIL"
$adminPassword = Get-DotEnvValue "AI_NGFW_ADMIN_PASSWORD"

Write-Host "[1/5] Starting Phase 8 control plane and Phase 2 isolated gateway lab..."
docker compose --profile phase8 --profile phase2 up -d --build | Out-Null
Start-Sleep -Seconds 4

$ready = $false
for ($i = 0; $i -lt 30; $i++) {
    try {
        $h = Invoke-RestMethod -Uri "http://127.0.0.1:8080/api/v1/health" -TimeoutSec 2
        if ($h.status -eq "ok") { $ready = $true; break }
    } catch { }
    Start-Sleep -Seconds 2
}
if (-not $ready) { throw "control-plane-api did not become ready" }

try {
    # Connect gateway to control-plane network for management sync path
    docker network connect ai-ngfw_default ai-ngfw-gateway
    $cpIp = (docker inspect -f "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}" ai-ngfw-control-plane-api).Trim()
    $cpUrl = "http://${cpIp}:8080"

    Write-Host "[2/5] Registering gateway node in Laravel and verifying HTTP 80 baseline..."
    $loginBody = @{ email = $adminEmail; password = $adminPassword } | ConvertTo-Json
    $login = Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8080/api/v1/auth/login" -Body $loginBody -ContentType "application/json"
    $headers = @{ Authorization = "Bearer $($login.token)" }

    $regBody = @{ name = "gw-cloud-sim"; hostname = "ai-ngfw-gateway"; region = "local-cloud-sim" } | ConvertTo-Json
    $reg = Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8080/api/v1/nodes/register" -Headers $headers -Body $regBody -ContentType "application/json"
    $gwId = $reg.node.id
    $gwToken = $reg.gateway_token

    # Deploy baseline policy v0.3.1 (allow HTTP 80) and sync gateway
    $basePol = @{
        policy_id = "cloud-baseline"
        version = "0.3.1"
        description = "Baseline allowing HTTP 80"
        rules = @(@{
            rule_id = "allow-web-http"
            action = "accept"
            protocol = "tcp"
            src_cidr = "172.28.10.0/24"
            dst_cidr = "172.28.20.0/24"
            dst_port = 80
        })
    } | ConvertTo-Json -Depth 4
    $baseCreated = Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8080/api/v1/policies" -Headers $headers -Body $basePol -ContentType "application/json"
    $baseId = $baseCreated.policy.id
    Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8080/api/v1/policies/$baseId/approve" -Headers $headers | Out-Null
    Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8080/api/v1/policies/$baseId/deploy" -Headers $headers | Out-Null

    $sync1 = docker exec ai-ngfw-gateway python3 /usr/local/bin/sync_agent.py --control-plane-url $cpUrl --node-id $gwId --gateway-token $gwToken --once | ConvertFrom-Json
    if ($sync1.status -ne "synced") { throw "Expected synced status, got $($sync1 | ConvertTo-Json -Compress)" }
    $code80 = docker exec ai-ngfw-traffic-gen curl -s -o /dev/null -w "%{http_code}" --max-time 4 http://172.28.20.10/
    if ($code80 -ne "200") { throw "Expected HTTP 200 on port 80, got $code80" }
    Write-Host "  OK: synced v$($sync1.enforced_policy_version), port 80=200"

    Write-Host "[3/5] Deploying lockdown policy v0.9.1 from Laravel -> gateway sync enforces block..."
    $lockPol = @{
        policy_id = "cloud-lockdown"
        version = "0.9.1"
        description = "Block HTTP 80 via remote signed sync"
        rules = @(@{
            rule_id = "deny-http-80"
            action = "drop"
            protocol = "tcp"
            src_cidr = "172.28.10.0/24"
            dst_cidr = "172.28.20.0/24"
            dst_port = 80
        })
    } | ConvertTo-Json -Depth 4
    $created = Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8080/api/v1/policies" -Headers $headers -Body $lockPol -ContentType "application/json"
    $polId = $created.policy.id
    Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8080/api/v1/policies/$polId/approve" -Headers $headers | Out-Null
    Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8080/api/v1/policies/$polId/deploy" -Headers $headers | Out-Null

    $sync2 = docker exec ai-ngfw-gateway python3 /usr/local/bin/sync_agent.py --control-plane-url $cpUrl --node-id $gwId --gateway-token $gwToken --once | ConvertFrom-Json
    if ($sync2.enforced_policy_version -ne "0.9.1") { throw "Expected v0.9.1 enforced, got $($sync2.enforced_policy_version)" }
    $ErrorActionPreference = "Continue"
    docker exec ai-ngfw-traffic-gen curl -s -o /dev/null --max-time 2 http://172.28.20.10/ 2>$null
    $blockedExit = $LASTEXITCODE
    $ErrorActionPreference = "Stop"
    if ($blockedExit -eq 0) { throw "Expected HTTP 80 blocked after remote v0.9.1 sync" }
    Write-Host "  OK: remote signed v0.9.1 applied, HTTP 80 blocked"

    Write-Host "[4/5] Simulating control-plane outage -> gateway stays fail-secure..."
    docker stop ai-ngfw-control-plane-api | Out-Null
    $syncOutage = docker exec ai-ngfw-gateway python3 /usr/local/bin/sync_agent.py --control-plane-url $cpUrl --node-id $gwId --gateway-token $gwToken --once | ConvertFrom-Json
    if ($syncOutage.status -ne "offline_resilient" -or $syncOutage.enforced_policy_version -ne "0.9.1") {
        throw "Expected offline_resilient on v0.9.1, got $($syncOutage | ConvertTo-Json -Compress)"
    }
    $ErrorActionPreference = "Continue"
    docker exec ai-ngfw-traffic-gen curl -s -o /dev/null --max-time 2 http://172.28.20.10/ 2>$null
    $outageBlocked = $LASTEXITCODE
    $ErrorActionPreference = "Stop"
    if ($outageBlocked -eq 0) { throw "Gateway stopped enforcing during control-plane outage!" }
    Write-Host "  OK: outage survived (offline_resilient, v0.9.1 still blocking HTTP 80)"

    Write-Host "[5/5] Restoring control plane, rolling back to v0.3.1, and verifying recovery..."
    docker start ai-ngfw-control-plane-api | Out-Null
    for ($i = 0; $i -lt 20; $i++) {
        try {
            $h = Invoke-RestMethod -Uri "http://127.0.0.1:8080/api/v1/health" -TimeoutSec 2
            if ($h.status -eq "ok") { break }
        } catch { }
        Start-Sleep -Seconds 1
    }
    $cpIp = (docker inspect -f "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}" ai-ngfw-control-plane-api).Trim()
    $cpUrl = "http://${cpIp}:8080"
    Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8080/api/v1/policies/$polId/rollback" -Headers $headers | Out-Null
    $syncRecover = docker exec ai-ngfw-gateway python3 /usr/local/bin/sync_agent.py --control-plane-url $cpUrl --node-id $gwId --gateway-token $gwToken --once | ConvertFrom-Json
    $codeRecovered = docker exec ai-ngfw-traffic-gen curl -s -o /dev/null -w "%{http_code}" --max-time 4 http://172.28.20.10/
    if ($syncRecover.enforced_policy_version -ne "0.3.1" -or $codeRecovered -ne "200") {
        throw "Recovery failed: ver=$($syncRecover.enforced_policy_version), http=$codeRecovered"
    }
    Write-Host "  OK: rolled back to v0.3.1, HTTP 80=200 restored"
}
finally {
    Write-Host "Tearing down Phase 9 stack..."
    docker compose --profile phase8 --profile phase2 down -v | Out-Null
}

Write-Host "Phase 9 cloud gateway sync & outage resilience verification PASSED."

