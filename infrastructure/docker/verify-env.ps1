# Phase 1 Windows host environment verification script for AI-NGFW
$ErrorActionPreference = "Continue"

Write-Host "=== AI-NGFW Phase 1 Environment Check (Windows) ==="

$checks = @(
    @{ Name = "Git"; Cmd = { git --version } },
    @{ Name = "Node.js"; Cmd = { node --version } },
    @{ Name = "Docker"; Cmd = { docker --version } },
    @{ Name = "Docker Compose"; Cmd = { docker compose version } },
    @{ Name = "WSL Distros"; Cmd = { wsl -l -v } }
)

foreach ($item in $checks) {
    Write-Host "`n[$($item.Name)]"
    try {
        & $item.Cmd
    } catch {
        Write-Host "NOT AVAILABLE: $($_.Exception.Message)" -ForegroundColor Yellow
    }
}

$wslConfig = Join-Path $env:USERPROFILE ".wslconfig"
Write-Host "`n[.wslconfig]"
if (Test-Path $wslConfig) {
    Write-Host "Found at $wslConfig"
    Get-Content $wslConfig
} else {
    Write-Host "Missing ($wslConfig). Copy infrastructure\docker\wslconfig.example to $wslConfig" -ForegroundColor Yellow
}

