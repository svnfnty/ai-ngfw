# Reproducible Phase 6 ML training, signing, unit/integration test, and live FastAPI check.
$ErrorActionPreference = "Stop"

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
Set-Location $repoRoot

Write-Host "[1/4] Building ml-inference container..."
docker compose --profile phase6 build ml-inference | Out-Null

Write-Host "[2/4] Running in-container ML + FastAPI verification suite..."
docker compose --profile phase6 run --rm --no-deps ml-inference python3 -m unittest -v /app/tests/ml/test_ml_pipeline_in_container.py

Write-Host "[3/4] Generating approved dataset and training Isolation Forest + Random Forest..."
docker compose --profile phase6 run --rm --no-deps ml-inference python3 /app/datasets/preprocessing/generate_benchmark_dataset.py
docker compose --profile phase6 run --rm --no-deps ml-inference python3 /app/ai-engine/anomaly-detection/pipeline.py --model isolation-forest --version 0.1.0
docker compose --profile phase6 run --rm --no-deps ml-inference python3 /app/ai-engine/anomaly-detection/pipeline.py --model random-forest --version 0.1.0

Write-Host "[4/4] Starting live FastAPI inference server and testing /health + /predict..."
docker compose --profile phase6 up -d ml-inference | Out-Null
try {
    $ready = $false
    for ($i = 0; $i -lt 20; $i++) {
        try {
            $h = Invoke-RestMethod -Uri "http://127.0.0.1:8001/health" -TimeoutSec 2
            if ($h.status -eq "ready" -and $h.verified -eq $true) { $ready = $true; break }
        } catch { }
        Start-Sleep -Seconds 1
    }
    if (-not $ready) { throw "ml-inference did not become ready" }

    $headers = @{ "X-API-Key" = "dev-lab-inference-key" }
    $benign = @{
        flow_id = "flow_benign_1"
        duration_sec = 0.4
        src_packets = 8
        dst_packets = 10
        src_bytes = 900
        dst_bytes = 3400
        protocol = "tcp"
        dst_port = 443
        conn_freq_window = 2
        failed_conn_ratio = 0.0
    } | ConvertTo-Json
    $attack = @{
        flow_id = "flow_10001"
        duration_sec = 0.01
        src_packets = 2
        dst_packets = 0
        src_bytes = 120
        dst_bytes = 0
        protocol = "tcp"
        dst_port = 44444
        conn_freq_window = 180
        failed_conn_ratio = 0.95
    } | ConvertTo-Json

    $r1 = Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8001/predict" -Headers $headers -Body $benign -ContentType "application/json"
    $r2 = Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8001/predict" -Headers $headers -Body $attack -ContentType "application/json"
    Write-Host "  Benign prediction: $($r1 | ConvertTo-Json -Compress)"
    Write-Host "  Attack prediction: $($r2 | ConvertTo-Json -Compress)"
    if ($r1.classification -ne "benign" -or $r2.classification -ne "suspicious") {
        throw "Unexpected classifications: benign=$($r1.classification), attack=$($r2.classification)"
    }
}
finally {
    Write-Host "Tearing down Phase 6 ml-inference..."
    docker compose --profile phase6 down | Out-Null
}

Write-Host "Phase 6 ML detection verification PASSED."

