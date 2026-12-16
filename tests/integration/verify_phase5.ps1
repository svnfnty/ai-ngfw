# Reproducible Phase 5 integration test against PostgreSQL 16.
$ErrorActionPreference = "Stop"

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
Set-Location $repoRoot

Write-Host "Starting PostgreSQL (phase5 profile) and building event-processor..."
docker compose --profile phase5 up -d --build postgres | Out-Null
docker compose --profile phase5 build event-processor | Out-Null

# Wait until postgres healthcheck reports healthy
for ($i = 0; $i -lt 20; $i++) {
    $health = docker inspect --format "{{.State.Health.Status}}" ai-ngfw-postgres 2>$null
    if ($health -eq "healthy") { break }
    Start-Sleep -Seconds 1
}
if ($health -ne "healthy") { throw "PostgreSQL failed to become healthy (status=$health)" }

try {
    Write-Host "[1/3] Ingesting Suricata EVE JSON + Zeek logs into PostgreSQL..."
    $ingest1 = docker compose --profile phase5 run --rm event-processor ingest --suricata-eve /data/sensors/suricata/eve.json --zeek-dir /data/sensors/zeek | ConvertFrom-Json
    Write-Host "  First run: inserted=$($ingest1.inserted_events), flows=$($ingest1.correlated_flows), failures=$($ingest1.malformed_or_oversized)"
    if ($ingest1.inserted_events -lt 5) { throw "Expected >= 5 inserted events, got $($ingest1.inserted_events)" }

    Write-Host "[2/3] Re-ingesting same files to verify PostgreSQL deduplication..."
    $ingest2 = docker compose --profile phase5 run --rm event-processor ingest --suricata-eve /data/sensors/suricata/eve.json --zeek-dir /data/sensors/zeek | ConvertFrom-Json
    Write-Host "  Second run: inserted=$($ingest2.inserted_events), duplicates=$($ingest2.duplicate_events)"
    if ($ingest2.inserted_events -ne 0 -or $ingest2.duplicate_events -ne $ingest1.inserted_events) {
        throw "Expected 0 new inserts and $($ingest1.inserted_events) duplicates on re-ingest"
    }

    Write-Host "[3/3] Querying stored Suricata alerts and table stats..."
    $alerts = docker compose --profile phase5 run --rm event-processor query --sensor suricata --event-type alert | ConvertFrom-Json
    if ($alerts.Count -ne 4) { throw "Expected 4 Suricata alerts in PostgreSQL, got $($alerts.Count)" }
    $stats = docker compose --profile phase5 run --rm event-processor stats | ConvertFrom-Json
    Write-Host "  Stats: events=$($stats.events), flows=$($stats.flows), failures=$($stats.failures)"
}
finally {
    Write-Host "Tearing down Phase 5 Postgres..."
    docker compose --profile phase5 down -v | Out-Null
}

Write-Host "Phase 5 PostgreSQL telemetry verification PASSED."

