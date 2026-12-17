<?php

namespace Tests\Feature;

use Database\Seeders\DatabaseSeeder;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Tests\TestCase;

class ControlPlaneApiTest extends TestCase
{
    use RefreshDatabase;

    protected function setUp(): void
    {
        parent::setUp();
        $this->seed(DatabaseSeeder::class);
    }

    private function loginAsAdmin(): array
    {
        $login = $this->postJson('/api/v1/auth/login', [
            'email' => env('AI_NGFW_ADMIN_EMAIL', 'admin@ai-ngfw.test'),
            'password' => env('AI_NGFW_ADMIN_PASSWORD', 'TestAdminPass123!'),
        ])->assertOk()->json();

        return ['Authorization' => 'Bearer ' . $login['token']];
    }

    public function test_human_login_rbac_and_policy_lifecycle_with_audit(): void
    {
        $orgId = DB::table('organizations')->value('id');
        $now = now();
        DB::table('users')->insert([
            'organization_id' => $orgId,
            'name' => 'Read Only Viewer',
            'email' => 'viewer@test.local',
            'password' => Hash::make('ViewerTestPass123!'),
            'role' => 'viewer',
            'created_at' => $now,
            'updated_at' => $now,
        ]);

        // 1. Viewer login succeeds
        $viewerLogin = $this->postJson('/api/v1/auth/login', [
            'email' => 'viewer@test.local',
            'password' => 'ViewerTestPass123!',
        ])->assertOk()->json();

        $viewerHeaders = ['Authorization' => 'Bearer ' . $viewerLogin['token']];

        // Change password rejects wrong current password and updates on valid current password
        $this->postJson('/api/v1/auth/change-password', [
            'current_password' => 'WrongPass123!',
            'new_password' => 'NewViewer2026!',
        ], $viewerHeaders)->assertStatus(422);

        $this->postJson('/api/v1/auth/change-password', [
            'current_password' => 'ViewerTestPass123!',
            'new_password' => 'NewViewer2026!',
        ], $viewerHeaders)->assertOk();

        // Viewer can read overview/policies, but gets 403 on policy creation
        $this->getJson('/api/v1/overview', $viewerHeaders)->assertOk();
        $this->postJson('/api/v1/policies', [
            'policy_id' => 'viewer-blocked',
            'version' => '0.7.0',
            'rules' => [['rule_id' => 'r1', 'action' => 'drop', 'protocol' => 'tcp', 'src_cidr' => '172.28.10.0/24', 'dst_cidr' => '172.28.20.0/24', 'dst_port' => 8080]],
        ], $viewerHeaders)->assertStatus(403);

        // 2. Admin login & full create -> approve -> deploy -> rollback lifecycle
        $adminHeaders = $this->loginAsAdmin();

        $baseline = $this->postJson('/api/v1/policies', [
            'policy_id' => 'baseline-http',
            'version' => '0.1.0',
            'description' => 'Allow lab HTTP',
            'rules' => [
                ['rule_id' => 'allow-web-http', 'action' => 'accept', 'protocol' => 'tcp', 'src_cidr' => '172.28.10.0/24', 'dst_cidr' => '172.28.20.0/24', 'dst_port' => 80],
            ],
        ], $adminHeaders)->assertCreated()->json('policy');
        $this->postJson("/api/v1/policies/{$baseline['id']}/approve", [], $adminHeaders)->assertOk();
        $this->postJson("/api/v1/policies/{$baseline['id']}/deploy", [], $adminHeaders)->assertOk();

        $created = $this->postJson('/api/v1/policies', [
            'policy_id' => 'lab-hardening',
            'version' => '0.2.0',
            'description' => 'Block telnet/alt-http',
            'rules' => [
                ['rule_id' => 'deny-23', 'action' => 'drop', 'protocol' => 'tcp', 'src_cidr' => '172.28.10.0/24', 'dst_cidr' => '172.28.20.0/24', 'dst_port' => 23],
            ],
        ], $adminHeaders)->assertCreated()->json('policy');

        $policyId = $created['id'];
        // Cannot deploy before approval
        $this->postJson("/api/v1/policies/{$policyId}/deploy", [], $adminHeaders)->assertStatus(422);

        $this->postJson("/api/v1/policies/{$policyId}/approve", [], $adminHeaders)
            ->assertOk()
            ->assertJsonPath('policy.status', 'approved');

        $this->postJson("/api/v1/policies/{$policyId}/deploy", [], $adminHeaders)
            ->assertOk()
            ->assertJsonPath('policy.status', 'deployed');

        $this->getJson('/api/v1/nodes', $adminHeaders)
            ->assertOk()
            ->assertJsonPath('nodes.0.enforced_policy_version', '0.2.0');

        $this->postJson("/api/v1/policies/{$policyId}/rollback", [], $adminHeaders)
            ->assertOk()
            ->assertJsonPath('restored_active.version', '0.1.0');

        $this->getJson('/api/v1/audit-logs', $adminHeaders)
            ->assertOk()
            ->assertJsonFragment(['action' => 'policy_rolled_back']);
    }

    public function test_gateway_auth_separation_and_event_ingestion(): void
    {
        $adminHeaders = $this->loginAsAdmin();

        // Seeded bootstrap admin exists with role admin and no legacy demo users.
        $this->assertDatabaseHas('users', ['role' => 'admin', 'email' => env('AI_NGFW_ADMIN_EMAIL')]);
        $this->assertDatabaseMissing('users', ['email' => 'secops@ai-ngfw.lab']);
        $this->assertDatabaseMissing('users', ['email' => 'viewer@ai-ngfw.lab']);

        $reg = $this->postJson('/api/v1/nodes/register', [
            'name' => 'gw-cloud-01',
            'hostname' => 'gw-cloud.internal',
            'region' => 'ap-southeast-1',
        ], $adminHeaders)->assertCreated()->json();

        $gwId = $reg['node']['id'];
        $gwHeaders = ['X-Gateway-Token' => $reg['gateway_token']];

        // Gateway token cannot access human policy approval endpoints
        $this->postJson('/api/v1/policies/1/approve', [], $gwHeaders)->assertStatus(401);

        // Gateway heartbeat succeeds
        $this->postJson("/api/v1/gateway/nodes/{$gwId}/heartbeat", [
            'status' => 'online',
            'enforced_policy_version' => '0.3.1',
        ], $gwHeaders)->assertOk();

        // Admin deploys a signed policy, then gateway pulls the latest signed policy
        $policy = $this->postJson('/api/v1/policies', [
            'policy_id' => 'cloud-baseline',
            'version' => '0.3.1',
            'rules' => [
                ['rule_id' => 'allow-web-http', 'action' => 'accept', 'protocol' => 'tcp', 'src_cidr' => '172.28.10.0/24', 'dst_cidr' => '172.28.20.0/24', 'dst_port' => 80],
            ],
        ], $adminHeaders)->assertCreated()->json('policy');
        $this->postJson("/api/v1/policies/{$policy['id']}/approve", [], $adminHeaders)->assertOk();
        $this->postJson("/api/v1/policies/{$policy['id']}/deploy", [], $adminHeaders)->assertOk();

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

        // AI predict + analyze work for the admin role
        $this->postJson('/api/v1/ai/predict', [
            'flow_id' => 'flow_99',
            'failed_conn_ratio' => 0.9,
            'conn_freq_window' => 200,
        ], $adminHeaders)->assertOk()->assertJsonPath('classification', 'suspicious');

        $this->postJson('/api/v1/ai/analyze', [
            'incident_id' => 'inc_seed_01',
        ], $adminHeaders)->assertOk()->assertJsonPath('report.incident_id', 'inc_seed_01');

        // Live WAF flow scoring uses the gateway credential, records a live prediction,
        // and raises one advisory ML alert per source IP within the dedupe window.
        $liveFlow = [
            'flow_id' => 'evt_waf_live_test_1',
            'correlation_id' => 'corr_live_test_1',
            'duration_sec' => 0.01,
            'src_packets' => 3,
            'dst_packets' => 1,
            'src_bytes' => 210,
            'dst_bytes' => 340,
            'protocol' => 'tcp',
            'dst_port' => 8090,
            'conn_freq_window' => 20,
            'failed_conn_ratio' => 0.9,
            'src_ip' => '198.51.100.23',
            'dst_ip' => '172.28.20.10',
            'flow_meta' => ['method' => 'GET', 'path' => '/wp-login.php', 'status' => 200],
        ];
        $this->postJson('/api/v1/gateway/ai/predict', $liveFlow, $gwHeaders)
            ->assertCreated()
            ->assertJsonPath('source', 'live_waf')
            ->assertJsonPath('classification', 'suspicious')
            ->assertJsonPath('alert_event_created', true);

        $this->assertDatabaseHas('ai_predictions', [
            'flow_id' => 'evt_waf_live_test_1',
            'source' => 'live_waf',
            'src_ip' => '198.51.100.23',
            'classification' => 'suspicious',
        ]);
        $this->assertDatabaseHas('security_events', [
            'src_ip' => '198.51.100.23',
            'event_type' => 'alert',
        ]);

        $repeat = $liveFlow;
        $repeat['flow_id'] = 'evt_waf_live_test_2';
        $this->postJson('/api/v1/gateway/ai/predict', $repeat, $gwHeaders)
            ->assertCreated()
            ->assertJsonPath('alert_event_created', false);
        $this->assertSame(
            1,
            DB::table('security_events')
                ->where('src_ip', '198.51.100.23')
                ->where('signature', 'like', 'AI-NGFW ML Anomaly%')
                ->count()
        );

        // Gateway token is still rejected on human-only AI endpoints.
        $this->postJson('/api/v1/ai/predict', ['flow_id' => 'x'], $gwHeaders)->assertStatus(401);
    }

    public function test_predictions_endpoint_is_paginated_with_global_stats(): void
    {
        $adminHeaders = $this->loginAsAdmin();
        $orgId = DB::table('organizations')->value('id');
        $now = now();

        $rows = [];
        for ($i = 1; $i <= 30; $i++) {
            $rows[] = [
                'organization_id' => $orgId,
                'flow_id' => "flow_{$i}",
                'model' => 'isolation-forest',
                'model_version' => '0.1.0',
                'anomaly_score' => 0.1 + ($i / 100),
                'classification' => $i <= 3 ? 'suspicious' : 'benign',
                'action' => $i <= 3 ? 'alert' : 'allow',
                'source' => $i <= 25 ? 'live_waf' : 'manual',
                'src_ip' => '198.51.100.' . (($i % 200) + 1),
                'dst_ip' => '172.28.20.10',
                'dst_port' => 8090,
                'flow_meta' => json_encode(['method' => 'GET', 'path' => '/', 'conn_freq_window' => $i]),
                'created_at' => $now,
                'updated_at' => $now,
            ];
        }
        DB::table('ai_predictions')->insert($rows);

        // Default page size is 25; page 2 returns the oldest 5 rows.
        $default = $this->getJson('/api/v1/predictions', $adminHeaders)
            ->assertOk()
            ->assertJsonPath('pagination.page', 1)
            ->assertJsonPath('pagination.per_page', 25)
            ->assertJsonPath('pagination.total', 30)
            ->assertJsonPath('pagination.total_pages', 2)
            ->json();
        $this->assertCount(25, $default['predictions']);
        $this->assertSame('flow_30', $default['predictions'][0]['flow_id']);
        $this->assertSame(25, $default['stats']['live_total']);
        $this->assertSame(3, $default['stats']['suspicious_live_total']);
        $this->assertEqualsWithDelta(0.35, (float) $default['stats']['latest_live_score'], 0.0001);

        $secondPage = $this->getJson('/api/v1/predictions?page=2&per_page=10', $adminHeaders)
            ->assertOk()
            ->assertJsonPath('pagination.page', 2)
            ->assertJsonPath('pagination.per_page', 10)
            ->assertJsonPath('pagination.total_pages', 3)
            ->json();
        $this->assertCount(10, $secondPage['predictions']);
        $this->assertSame('flow_20', $secondPage['predictions'][0]['flow_id']);
        $this->assertSame('flow_11', $secondPage['predictions'][9]['flow_id']);

        // Out-of-range pages clamp to the last page and per_page is capped at 100.
        $clamped = $this->getJson('/api/v1/predictions?page=999&per_page=500', $adminHeaders)
            ->assertOk()
            ->assertJsonPath('pagination.page', 1)
            ->assertJsonPath('pagination.per_page', 100)
            ->json();
        $this->assertCount(30, $clamped['predictions']);
    }

    public function test_list_endpoints_are_paginated_and_events_filterable(): void
    {
        $adminHeaders = $this->loginAsAdmin();
        $orgId = DB::table('organizations')->value('id');
        $now = now();

        $eventRows = [];
        $incidentRows = [];
        $auditRows = [];
        $policyRows = [];
        $networkRows = [];
        $intelRows = [];
        for ($i = 1; $i <= 5; $i++) {
            $eventRows[] = [
                'organization_id' => $orgId,
                'event_id' => "evt_page_{$i}",
                'correlation_id' => "corr_page_{$i}",
                'source_sensor' => $i % 2 === 1 ? 'suricata' : 'zeek',
                'event_type' => 'alert',
                'severity' => $i >= 4 ? 3 : 1,
                'occurred_at' => $now->copy()->subMinutes(6 - $i),
                'src_ip' => "198.51.100.{$i}",
                'dst_ip' => '172.28.20.10',
                'dst_port' => 80,
                'protocol' => 'tcp',
                'signature' => $i === 5 ? 'SQL Injection Probe' : "sig {$i}",
                'metadata' => json_encode([]),
                'provenance' => json_encode([]),
                'created_at' => $now,
                'updated_at' => $now,
            ];
            $incidentRows[] = [
                'organization_id' => $orgId,
                'incident_key' => "inc_page_{$i}",
                'title' => "Incident {$i}",
                'severity' => $i >= 4 ? 'high' : 'medium',
                'status' => 'open',
                'created_at' => $now,
                'updated_at' => $now,
            ];
            $auditRows[] = [
                'organization_id' => $orgId,
                'actor_type' => 'human',
                'actor_id' => '1',
                'action' => "page_action_{$i}",
                'target_type' => 'test',
                'target_id' => (string) $i,
                'details' => json_encode(['i' => $i]),
                'created_at' => $now,
            ];
            $policyRows[] = [
                'organization_id' => $orgId,
                'policy_id' => "page-policy-{$i}",
                'version' => '0.1.0',
                'status' => $i <= 3 ? 'pending_approval' : 'deployed',
                'rules' => json_encode([['rule_id' => "r{$i}"]]),
                'created_at' => $now,
                'updated_at' => $now,
            ];
            $networkRows[] = [
                'organization_id' => $orgId,
                'name' => "Segment {$i}",
                'cidr' => "10.0.{$i}.0/24",
                'zone' => 'protected',
                'created_at' => $now,
                'updated_at' => $now,
            ];
            $intelRows[] = [
                'organization_id' => $orgId,
                'indicator' => "indicator-{$i}.example",
                'indicator_type' => 'domain',
                'source' => 'manual-test',
                'severity' => 'high',
                'tags' => json_encode(['test']),
                'created_at' => $now,
                'updated_at' => $now,
            ];
        }
        DB::table('security_events')->insert($eventRows);
        DB::table('incidents')->insert($incidentRows);
        DB::table('audit_logs')->insert($auditRows);
        DB::table('firewall_policies')->insert($policyRows);
        DB::table('protected_networks')->insert($networkRows);
        DB::table('threat_intelligence')->insert($intelRows);
        $auditTotal = DB::table('audit_logs')->where('organization_id', $orgId)->count();

        // Events: newest first, page metadata, full summary independent of paging.
        $eventsPage = $this->getJson('/api/v1/events?page=2&per_page=2', $adminHeaders)
            ->assertOk()
            ->assertJsonPath('pagination.page', 2)
            ->assertJsonPath('pagination.per_page', 2)
            ->assertJsonPath('pagination.total', 5)
            ->assertJsonPath('pagination.total_pages', 3)
            ->assertJsonPath('summary.total', 5)
            ->assertJsonPath('summary.by_sensor.suricata.total', 3)
            ->assertJsonPath('summary.by_sensor.zeek.alerts', 1)
            ->json();
        $this->assertCount(2, $eventsPage['events']);
        $this->assertSame('evt_page_3', $eventsPage['events'][0]['event_id']);

        // Events: server-side sensor, minimum-severity, and text filters.
        $filtered = $this->getJson('/api/v1/events?sensor=suricata&severity_min=3&q=sql', $adminHeaders)
            ->assertOk()
            ->assertJsonPath('pagination.total', 1)
            ->assertJsonPath('events.0.event_id', 'evt_page_5')
            ->json();
        $this->assertCount(1, $filtered['events']);

        $this->getJson('/api/v1/incidents?page=2&per_page=2', $adminHeaders)
            ->assertOk()
            ->assertJsonPath('pagination.total', 5)
            ->assertJsonPath('pagination.page', 2)
            ->assertJsonCount(2, 'incidents');

        $this->getJson('/api/v1/audit-logs?per_page=2', $adminHeaders)
            ->assertOk()
            ->assertJsonPath('pagination.total', $auditTotal)
            ->assertJsonPath('pagination.total_pages', (int) ceil($auditTotal / 2))
            ->assertJsonCount(2, 'audit_logs');

        $this->getJson('/api/v1/policies?page=2&per_page=2', $adminHeaders)
            ->assertOk()
            ->assertJsonPath('pagination.total', 5)
            ->assertJsonPath('pagination.page', 2)
            ->assertJsonPath('stats.pending_total', 3)
            ->assertJsonCount(2, 'policies');

        $this->getJson('/api/v1/networks?per_page=2', $adminHeaders)
            ->assertOk()
            ->assertJsonPath('pagination.total', 5)
            ->assertJsonCount(2, 'networks');

        // Threat intel: 5 from DatabaseSeeder + 5 from test data = 10 total for this org
        $this->getJson('/api/v1/threat-intel?per_page=2', $adminHeaders)
            ->assertOk()
            ->assertJsonPath('pagination.total', 10)
            ->assertJsonCount(2, 'indicators');
    }

    public function test_admin_can_register_protected_subnet(): void
    {
        $adminHeaders = $this->loginAsAdmin();
        $nodeId = (int) DB::table('firewall_nodes')->value('id');
        $payload = [
            'name' => 'Protected App VLAN',
            'cidr' => '172.28.20.0/24',
            'zone' => 'protected',
            'firewall_node_id' => $nodeId,
        ];

        $this->postJson('/api/v1/networks', $payload, $adminHeaders)
            ->assertCreated()
            ->assertJsonPath('network.name', 'Protected App VLAN')
            ->assertJsonPath('network.cidr', '172.28.20.0/24')
            ->assertJsonPath('network.zone', 'protected')
            ->assertJsonPath('network.firewall_node_id', $nodeId);

        $this->assertDatabaseHas('protected_networks', [
            'name' => 'Protected App VLAN',
            'cidr' => '172.28.20.0/24',
            'zone' => 'protected',
            'firewall_node_id' => $nodeId,
        ]);

        // Duplicate CIDR, invalid CIDR, and invalid zone are rejected.
        $this->postJson('/api/v1/networks', $payload, $adminHeaders)->assertStatus(422);
        $this->postJson('/api/v1/networks', [
            'name' => 'Bad CIDR',
            'cidr' => 'not-a-cidr',
            'zone' => 'protected',
        ], $adminHeaders)->assertStatus(422);
        $this->postJson('/api/v1/networks', [
            'name' => 'Bad Zone',
            'cidr' => '10.0.0.0/24',
            'zone' => 'public',
        ], $adminHeaders)->assertStatus(422);

        // Overview count and paginated list reflect the new subnet.
        $this->getJson('/api/v1/overview', $adminHeaders)
            ->assertOk()
            ->assertJsonPath('counts.protected_networks', 1);

        $this->getJson('/api/v1/networks', $adminHeaders)
            ->assertOk()
            ->assertJsonPath('pagination.total', 1)
            ->assertJsonPath('networks.0.name', 'Protected App VLAN');

        $this->getJson('/api/v1/audit-logs', $adminHeaders)
            ->assertOk()
            ->assertJsonFragment(['action' => 'protected_network_registered']);

        // Viewer role cannot register subnets.
        DB::table('users')->insert([
            'organization_id' => DB::table('organizations')->value('id'),
            'name' => 'Subnet Viewer',
            'email' => 'viewer-subnet@test.local',
            'password' => Hash::make('ViewerSubnetPass123!'),
            'role' => 'viewer',
            'created_at' => now(),
            'updated_at' => now(),
        ]);
        $viewer = $this->postJson('/api/v1/auth/login', [
            'email' => 'viewer-subnet@test.local',
            'password' => 'ViewerSubnetPass123!',
        ])->assertOk()->json();
        $this->postJson('/api/v1/networks', [
            'name' => 'Viewer Subnet',
            'cidr' => '10.10.0.0/24',
            'zone' => 'protected',
        ], ['Authorization' => 'Bearer ' . $viewer['token']])->assertStatus(403);
    }
}
