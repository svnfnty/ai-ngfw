<?php

use Illuminate\Support\Facades\Route;

// API-only service: do not expose the default Laravel welcome page.
Route::get('/', function () {
    return response()->json([
        'service' => 'ai-ngfw-control-plane',
        'status' => 'ok',
        'api_base' => '/api/v1',
        'health' => '/api/v1/health',
    ], 200, ['Cache-Control' => 'no-store']);
});
