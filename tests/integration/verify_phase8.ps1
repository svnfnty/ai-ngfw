# Reproducible Phase 8 integration test: PostgreSQL + Laravel API + React Nginx dashboard.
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

Write-Host "[1/4] Building and starting Phase 8 control plane (postgres + control-plane-api + dashboard)..."
docker compose --profile phase8 up -d --build | Out-Null

try {
    $ready = $false
    for ($i = 0; $i -lt 30; $i++) {
        try {
            $h = Invoke-RestMethod -Uri "http://127.0.0.1:8080/api/v1/health" -TimeoutSec 2
            if ($h.status -eq "ok") { $ready = $true; break }
        } catch { }
        Start-Sleep -Seconds 2
    }
    if (-not $ready) { throw "Laravel control-plane-api did not become ready" }

    Write-Host "[2/4] Verifying React dashboard via Nginx (http://127.0.0.1:5173/)..."
    $html = (Invoke-WebRequest -Uri "http://127.0.0.1:5173/" -UseBasicParsing -TimeoutSec 5).Content
    if ($html -notmatch "AI-NGFW Control Plane") { throw "Dashboard HTML missing expected title" }

    Write-Host "[3/4] Logging in via proxied /api/v1/auth/login and querying overview..."
    $loginBody = @{ email = $adminEmail; password = $adminPassword } | ConvertTo-Json
    $login = Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:5173/api/v1/auth/login" -Body $loginBody -ContentType "application/json"
    $headers = @{ Authorization = "Bearer $($login.token)" }

    $overview = Invoke-RestMethod -Uri "http://127.0.0.1:5173/api/v1/overview" -Headers $headers
    if ($overview.counts.nodes_online -lt 1) {
        throw "Unexpected overview counts from PostgreSQL (no online gateway node)"
    }

    Write-Host "[4/4] Creating, approving, deploying, and rolling back a policy via live PostgreSQL API..."
    $baselinePol = @{
        policy_id = "live-phase8-baseline"
        version = "0.1.0"
        description = "Baseline HTTP allowance"
        rules = @(@{
            rule_id = "allow-web-http"
            action = "accept"
            protocol = "tcp"
            src_cidr = "172.28.10.0/24"
            dst_cidr = "172.28.20.0/24"
            dst_port = 80
        })
    } | ConvertTo-Json -Depth 4
    $base = Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:5173/api/v1/policies" -Headers $headers -Body $baselinePol -ContentType "application/json"
    $baseId = $base.policy.id
    Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:5173/api/v1/policies/$baseId/approve" -Headers $headers | Out-Null
    Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:5173/api/v1/policies/$baseId/deploy" -Headers $headers | Out-Null

    $newPol = @{
        policy_id = "live-phase8-test"
        version = "0.7.9"
        rules = @(@{
            rule_id = "deny-telnet"
            action = "drop"
            protocol = "tcp"
            src_cidr = "172.28.10.0/24"
            dst_cidr = "172.28.20.0/24"
            dst_port = 23
        })
    } | ConvertTo-Json -Depth 4

    $created = Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:5173/api/v1/policies" -Headers $headers -Body $newPol -ContentType "application/json"
    $polId = $created.policy.id
    Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:5173/api/v1/policies/$polId/approve" -Headers $headers | Out-Null
    Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:5173/api/v1/policies/$polId/deploy" -Headers $headers | Out-Null
    $rb = Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:5173/api/v1/policies/$polId/rollback" -Headers $headers
    if ($rb.restored_active.version -ne "0.1.0") { throw "Rollback did not restore v0.1.0" }

    Write-Host "  OK: dashboard + PostgreSQL + Laravel API lifecycle verified (restored v$($rb.restored_active.version))"
}
finally {
    Write-Host "Tearing down Phase 8 stack..."
    docker compose --profile phase8 down -v | Out-Null
}

Write-Host "Phase 8 control plane verification PASSED."
