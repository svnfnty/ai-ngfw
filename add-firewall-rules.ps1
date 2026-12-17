# Add Windows Firewall inbound rules for the AI-NGFW public ports.
# Run PowerShell as Administrator.
# Ports: 8080 (API WAF), 8086 (TaskManager WAF), 8090 (NovaCart WAF), 5173 (Dashboard)

$rules = @(
    @{ Name = "AI-NGFW API (8080)"; Port = 8080 },
    @{ Name = "AI-NGFW TaskManager (8086)"; Port = 8086 },
    @{ Name = "AI-NGFW NovaCart (8090)"; Port = 8090 },
    @{ Name = "AI-NGFW Dashboard (5173)"; Port = 5173 }
)

foreach ($rule in $rules) {
    $existing = Get-NetFirewallRule -DisplayName $rule.Name -ErrorAction SilentlyContinue
    if (-not $existing) {
        New-NetFirewallRule -DisplayName $rule.Name -Direction Inbound -LocalPort $rule.Port -Protocol TCP -Action Allow -Enabled True | Out-Null
        Write-Host "Created rule: $rule.Name (port $($rule.Port))"
    } else {
        Write-Host "Rule already exists: $($rule.Name) (port $($rule.Port))"
    }
}

Write-Host "Done. Inbound rules for 8080, 8086, 8090, 5173 are allowed."
