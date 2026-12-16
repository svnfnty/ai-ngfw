<?php

namespace Tests\Feature;

use Database\Seeders\DatabaseSeeder;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Tests\TestCase;

class ControlPlaneApiTest extends TestCase
{
    use RefreshDatabase;

    protected function setUp(): void
    {
        parent::setUp();
        $this->seed(DatabaseSeeder::class);
    }

    public function test_human_login_rbac_and_policy_lifecycle_with_audit(): void
    {
        // 1. Viewer login succeeds
        $viewerLogin = $this->postJson('/api/v1/auth/login', [
            'email' => 'viewer@ai-ngfw.lab',
            'password' => 'ViewerLab2026!',
        ])->assertOk()->json();

        $viewerHeaders = ['Authorization' => 'Bearer ' . $viewerLogin['token']];

        // Change password rejects wrong current password and updates on valid current password
        $this->postJson('/api/v1/auth/change-password', [
            'current_password' => 'WrongPass123!',
            'new_password' => 'NewViewer2026!',
        ], $viewerHeaders)->assertStatus(422);

        $this->postJson('/api/v1/auth/change-password', [
            'current_password' => 'ViewerLab2026!',
            'new_password' => 'NewViewer2026!',
        ], $viewerHeaders)->assertOk();

        // Viewer can read overview/policies, but gets 403 on policy creation
        $this->getJson('/api/v1/overview', $viewerHeaders)->assertOk();
        $this->postJson('/api/v1/policies', [
            'policy_id' => 'viewer-blocked',
            'version' => '0.7.0',
            'rules' => [['rule_id' => 'r1', 'action' => 'drop', 'protocol' => 'tcp', 'src_cidr' => '172.28.10.0/24', 'dst_cidr' => '172.28.20.0/24', 'dst_port' => 8080]],
        ], $viewerHeaders)->assertStatus(403);

        // 2. SecOps login & full create -> approve -> deploy -> rollback
        $secopsLogin = $this->postJson('/api/v1/auth/login', [
            'email' => 'secops@ai-ngfw.lab',
            'password' => 'AiNgfwLab2026!',
        ])->assertOk()->json();
        $secopsHeaders = ['Authorization' => 'Bearer ' . $secopsLogin['token']];

        $created = $this->postJson('/api/v1/policies', [
            'policy_id' => 'lab-hardening',
            'version' => '0.7.1',
            'description' => 'Block telnet/alt-http',
            'rules' => [
                ['rule_id' => 'deny-23', 'action' => 'drop', 'protocol' => 'tcp', 'src_cidr' => '172.28.10.0/24', 'dst_cidr' => '172.28.20.0/24', 'dst_port' => 23],
            ],
        ], $secopsHeaders)->assertCreated()->json('policy');

        $policyId = $created['id'];
        // Cannot deploy before approval
        $this->postJson("/api/v1/policies/{$policyId}/deploy", [], $secopsHeaders)->assertStatus(422);

        $this->postJson("/api/v1/policies/{$policyId}/approve", [], $secopsHeaders)
            ->assertOk()
            ->assertJsonPath('policy.status', 'approved');

        $this->postJson("/api/v1/policies/{$policyId}/deploy", [], $secopsHeaders)
            ->assertOk()
            ->assertJsonPath('policy.status', 'deployed');

        $this->getJson('/api/v1/nodes', $secopsHeaders)
            ->assertOk()
            ->assertJsonPath('nodes.0.enforced_policy_version', '0.7.1');

        $this->postJson("/api/v1/policies/{$policyId}/rollback", [], $secopsHeaders)
            ->assertOk()
            ->assertJsonPath('restored_active.version', '0.3.1');

        $this->getJson('/api/v1/audit-logs', $secopsHeaders)
            ->assertOk()
            ->assertJsonFragment(['action' => 'policy_rolled_back']);
    }

    public function test_gateway_auth_separation_and_event_ingestion(): void
    {
        $secopsLogin = $this->postJson('/api/v1/auth/login', [
            'email' => 'secops@ai-ngfw.lab',
            'password' => 'AiNgfwLab2026!',
        ])->assertOk()->json();
        $secopsHeaders = ['Authorization' => 'Bearer ' . $secopsLogin['token']];

        $reg = $this->postJson('/api/v1/nodes/register', [
            'name' => 'gw-cloud-01',
            'hostname' => 'gw-cloud.internal',
            'region' => 'ap-southeast-1',
        ], $secopsHeaders)->assertCreated()->json();

        $gwId = $reg['node']['id'];
        $gwHeaders = ['X-Gateway-Token' => $reg['gateway_token']];

        // Gateway token cannot access human policy approval endpoints
        $this->postJson('/api/v1/policies/1/approve', [], $gwHeaders)->assertStatus(401);

        // Gateway heartbeat + event ingestion + signed policy pull succeed
        $this->postJson("/api/v1/gateway/nodes/{$gwId}/heartbeat", [
            'status' => 'online',
            'enforced_policy_version' => '0.3.1',
        ], $gwHeaders)->assertOk();

        $this->getJson('/api/v1/gateway/policies/latest', $gwHeaders)
            ->assertOk()
            ->assertJsonPath('policy.version', '0.3.1')
            ->assertJsonPath('integrity.alg', 'hmac-sha256');

        $this->postJson('/api/v1/events/ingest', [
            'events' => [[
                'event_id' => 'evt_gw_test_1',
                'correlation_id' => 'corr_gw_1',
                'source_sensor' => 'suricata',
                'event_type' => 'alert',
                'severity' => 3,
                'occurred_at' => now()->toIso8601String(),
                'src_ip' => '203.0.113.45',
                'dst_ip' => '172.28.20.10',
                'dst_port' => 80,
                'protocol' => 'tcp',
                'signature' => 'Simulated External Probe',
            ]],
        ], $gwHeaders)->assertCreated()->assertJsonPath('inserted', 1);

        // AI predict + analyze work for SecOps
        $this->postJson('/api/v1/ai/predict', [
            'flow_id' => 'flow_99',
            'failed_conn_ratio' => 0.9,
            'conn_freq_window' => 200,
        ], $secopsHeaders)->assertOk()->assertJsonPath('classification', 'suspicious');

        $this->postJson('/api/v1/ai/analyze', [
            'incident_id' => 'inc_seed_01',
        ], $secopsHeaders)->assertOk()->assertJsonPath('report.incident_id', 'inc_seed_01');
    }
}

