<?php

namespace Tests\Feature;

use Tests\TestCase;

class ExampleTest extends TestCase
{
    public function test_root_returns_minimal_api_service_info(): void
    {
        $response = $this->get('/');

        $response
            ->assertOk()
            ->assertHeader('Content-Type', 'application/json')
            ->assertJsonPath('service', 'ai-ngfw-control-plane')
            ->assertJsonPath('status', 'ok')
            ->assertJsonPath('api_base', '/api/v1')
            ->assertDontSee('Laravel');
    }

    public function test_health_endpoint_is_available(): void
    {
        $this->getJson('/api/v1/health')
            ->assertOk()
            ->assertJsonPath('status', 'ok')
            ->assertJsonPath('service', 'ai-ngfw-control-plane');
    }
}
