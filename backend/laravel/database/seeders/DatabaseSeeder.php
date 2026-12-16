<?php

namespace Database\Seeders;

use Illuminate\Database\Seeder;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;

class DatabaseSeeder extends Seeder
{
    public function run(): void
    {
        if (DB::table('organizations')->exists()) {
            return;
        }

        $now = now();
        $orgId = DB::table('organizations')->insertGetId([
            'name' => 'AI-NGFW Research Lab',
            'slug' => 'ai-ngfw-lab',
            'created_at' => $now,
            'updated_at' => $now,
        ]);

        $secopsId = DB::table('users')->insertGetId([
            'organization_id' => $orgId,
            'name' => 'SecOps Lead',
            'email' => 'secops@ai-ngfw.lab',
            'password' => Hash::make('AiNgfwLab2026!'),
            'role' => 'secops',
            'created_at' => $now,
            'updated_at' => $now,
        ]);

        DB::table('users')->insert([
            'organization_id' => $orgId,
            'name' => 'Lab Viewer',
            'email' => 'viewer@ai-ngfw.lab',
            'password' => Hash::make('ViewerLab2026!'),
            'role' => 'viewer',
            'created_at' => $now,
            'updated_at' => $now,
        ]);

        $nodeId = DB::table('firewall_nodes')->insertGetId([
            'organization_id' => $orgId,
            'name' => 'gw-lab-01',
            'hostname' => 'ai-ngfw-gateway',
            'region' => 'wsl2-docker-lab',
            'status' => 'online',
            'enforced_policy_version' => '0.3.1',
            'token_hash' => hash('sha256', 'ngfw_gw_seeded_lab_token'),
            'last_heartbeat_at' => $now,
            'metadata' => json_encode(['interfaces' => ['eth0' => '172.28.10.2/24', 'eth1' => '172.28.20.2/24']]),
            'created_at' => $now,
            'updated_at' => $now,
        ]);

        DB::table('protected_networks')->insert([
            ['organization_id' => $orgId, 'firewall_node_id' => $nodeId, 'name' => 'Simulated External Segment', 'cidr' => '172.28.10.0/24', 'zone' => 'untrusted', 'created_at' => $now, 'updated_at' => $now],
            ['organization_id' => $orgId, 'firewall_node_id' => $nodeId, 'name' => 'Protected Test Subnet', 'cidr' => '172.28.20.0/24', 'zone' => 'protected', 'created_at' => $now, 'updated_at' => $now],
        ]);

        DB::table('threat_intelligence')->insert([
            'organization_id' => $orgId,
            'indicator' => 'ai-ngfw-scanner',
            'indicator_type' => 'http_user_agent',
            'source' => 'lab-internal-feed',
            'severity' => 'medium',
            'tags' => json_encode(['recon', 'lab-signature']),
            'created_at' => $now,
            'updated_at' => $now,
        ]);

        DB::table('ai_models')->insert([
            [
                'name' => 'isolation-forest',
                'version' => '0.1.0',
                'artifact_sha256' => '1b4bfc3b944d39332f8c1be740f325d592e1d42e89f98e44c014ee5bde3cc06d',
                'signature_verified' => true,
                'status' => 'active',
                'metrics' => json_encode(['precision' => 0.8936, 'recall' => 0.9545, 'f1' => 0.9231, 'fpr' => 0.0368]),
                'created_at' => $now,
                'updated_at' => $now,
            ],
            [
                'name' => 'random-forest',
                'version' => '0.1.0',
                'artifact_sha256' => '1b4bfc3b944d39332f8c1be740f325d592e1d42e89f98e44c014ee5bde3cc06d',
                'signature_verified' => true,
                'status' => 'benchmark',
                'metrics' => json_encode(['precision' => 1.0, 'recall' => 1.0, 'f1' => 1.0, 'fpr' => 0.0]),
                'created_at' => $now,
                'updated_at' => $now,
            ],
        ]);

        DB::table('firewall_policies')->insert([
            'organization_id' => $orgId,
            'policy_id' => 'lab-baseline',
            'version' => '0.3.1',
            'status' => 'deployed',
            'description' => 'Isolated lab baseline allowing HTTP 80 and rate-limited ICMP',
            'rules' => json_encode([
                ['rule_id' => 'allow-web-http', 'action' => 'accept', 'protocol' => 'tcp', 'src_cidr' => '172.28.10.0/24', 'dst_cidr' => '172.28.20.0/24', 'dst_port' => 80],
                ['rule_id' => 'deny-alt-http-8080', 'action' => 'drop', 'protocol' => 'tcp', 'src_cidr' => '172.28.10.0/24', 'dst_cidr' => '172.28.20.0/24', 'dst_port' => 8080],
            ]),
            'created_by' => $secopsId,
            'approved_by' => $secopsId,
            'approved_at' => $now,
            'deployed_at' => $now,
            'signature_sha256' => hash('sha256', 'lab-baseline-0.3.1'),
            'created_at' => $now,
            'updated_at' => $now,
        ]);
    }
}
