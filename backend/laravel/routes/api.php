<?php

use App\Http\Controllers\Api\V1\AiProxyController;
use App\Http\Controllers\Api\V1\AuthController;
use App\Http\Controllers\Api\V1\NodeController;
use App\Http\Controllers\Api\V1\PolicyController;
use App\Http\Controllers\Api\V1\TelemetryController;
use Illuminate\Support\Facades\Route;

Route::prefix('v1')->middleware('throttle:60,1')->group(function () {
    Route::get('/health', fn () => response()->json(['status' => 'ok', 'service' => 'ai-ngfw-control-plane']));

    // Human Authentication
    Route::post('/auth/login', [AuthController::class, 'login']);

    Route::middleware('auth.human')->group(function () {
        Route::post('/auth/logout', [AuthController::class, 'logout']);
        Route::get('/auth/me', [AuthController::class, 'me']);
        Route::post('/auth/change-password', [AuthController::class, 'changePassword']);

        // Read-only operator endpoints (all authenticated roles)
        Route::get('/overview', [TelemetryController::class, 'overview']);
        Route::get('/nodes', [NodeController::class, 'index']);
        Route::get('/nodes/{id}/health', [NodeController::class, 'health']);
        Route::get('/networks', [TelemetryController::class, 'networks']);
        Route::get('/events', [TelemetryController::class, 'events']);
        Route::get('/incidents', [TelemetryController::class, 'incidents']);
        Route::get('/incidents/{id}', [TelemetryController::class, 'showIncident']);
        Route::get('/threat-intel', [TelemetryController::class, 'threatIntel']);
        Route::get('/models', [TelemetryController::class, 'models']);
        Route::get('/predictions', [TelemetryController::class, 'predictions']);
        Route::get('/policies', [PolicyController::class, 'index']);
        Route::get('/audit-logs', [TelemetryController::class, 'auditLogs']);
        Route::get('/reports/export', [TelemetryController::class, 'exportReport']);

        // AI investigation & prediction (admin, secops, analyst)
        Route::middleware('role:admin,secops,analyst')->group(function () {
            Route::post('/ai/predict', [AiProxyController::class, 'predict']);
            Route::post('/ai/analyze', [AiProxyController::class, 'analyze']);
        });

        // Privileged infrastructure & policy enforcement actions (admin, secops only)
        Route::middleware('role:admin,secops')->group(function () {
            Route::post('/nodes/register', [NodeController::class, 'register']);
            Route::post('/policies', [PolicyController::class, 'store']);
            Route::post('/policies/{id}/approve', [PolicyController::class, 'approve']);
            Route::post('/policies/{id}/deploy', [PolicyController::class, 'deploy']);
            Route::post('/policies/{id}/rollback', [PolicyController::class, 'rollback']);
        });
    });

    // Dedicated Gateway-to-Control-Plane Authentication (cannot approve/deploy policies)
    Route::prefix('gateway')->middleware('auth.gateway')->group(function () {
        Route::post('/nodes/{id}/heartbeat', [NodeController::class, 'heartbeat']);
        Route::post('/events/ingest', [TelemetryController::class, 'ingest']);
        Route::get('/policies/latest', [PolicyController::class, 'latestForGateway']);
    });

    // Direct ingest alias authenticated via gateway token
    Route::post('/events/ingest', [TelemetryController::class, 'ingest'])->middleware('auth.gateway');
});

