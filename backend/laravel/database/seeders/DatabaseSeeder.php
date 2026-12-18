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

        $adminEmail = (string) env('AI_NGFW_ADMIN_EMAIL', 'admin@ai-ngfw.lab');
        $adminPassword = (string) env('AI_NGFW_ADMIN_PASSWORD', '');
        if ($adminPassword === '') {
            throw new \RuntimeException('AI_NGFW_ADMIN_PASSWORD must be set before seeding the control plane.');
        }
        $adminName = (string) env('AI_NGFW_ADMIN_NAME', 'Administrator');
        $orgName = (string) env('AI_NGFW_ORG_NAME', 'AI-NGFW');
        $gatewayToken = (string) env('AI_NGFW_GATEWAY_TOKEN', '');
        if ($gatewayToken === '') {
            throw new \RuntimeException('AI_NGFW_GATEWAY_TOKEN must be set before seeding the control plane.');
        }

        $now = now();
        $orgId = DB::table('organizations')->insertGetId([
            'name' => $orgName,
            'slug' => 'ai-ngfw',
            'created_at' => $now,
            'updated_at' => $now,
        ]);

        DB::table('users')->insert([
            'organization_id' => $orgId,
            'name' => $adminName,
            'email' => $adminEmail,
            'password' => Hash::make($adminPassword),
            'role' => 'admin',
            'created_at' => $now,
            'updated_at' => $now,
        ]);

        // Internal gateway identity used by the live WAF sensor to ship events and flow scores.
        // Its token is rotated through AI_NGFW_GATEWAY_TOKEN (shared with the waf-sensor service).
        DB::table('firewall_nodes')->insert([
            'organization_id' => $orgId,
            'name' => 'waf-sensor-gateway',
            'hostname' => 'ai-ngfw-waf-sensor',
            'region' => 'local',
            'status' => 'online',
            'enforced_policy_version' => 'none',
            'token_hash' => hash('sha256', $gatewayToken),
            'last_heartbeat_at' => $now,
            'metadata' => json_encode(['purpose' => 'live_waf_sensor']),
            'created_at' => $now,
            'updated_at' => $now,
        ]);

        // Verified model registry entries (metadata only; artifacts are signed on disk).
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

        // Seed threat intelligence (watchlisted indicators used to enrich alerts).
        DB::table('threat_intelligence')->insert([
            [
                'organization_id' => $orgId,
                'indicator' => '45.77.102.140',
                'indicator_type' => 'ip',
                'source' => 'abuse.ch',
                'severity' => 3,
                'tags' => json_encode(['malware', 'c2', 'emotet']),
                'created_at' => $now,
                'updated_at' => $now,
            ],
            [
                'organization_id' => $orgId,
                'indicator' => '185.220.101.1',
                'indicator_type' => 'ip',
                'source' => 'firehol',
                'severity' => 2,
                'tags' => json_encode(['tor', 'exit-node']),
                'created_at' => $now,
                'updated_at' => $now,
            ],
            [
                'organization_id' => $orgId,
                'indicator' => 'malicious-download.example.com',
                'indicator_type' => 'domain',
                'source' => 'alienvault',
                'severity' => 3,
                'tags' => json_encode(['malware', 'trojan']),
                'created_at' => $now,
                'updated_at' => $now,
            ],
            [
                'organization_id' => $orgId,
                'indicator' => 'Mozilla/5.0 (compatible; Masscan/1.0)',
                'indicator_type' => 'user_agent',
                'source' => 'custom',
                'severity' => 1,
                'tags' => json_encode(['scanner', 'recon']),
                'created_at' => $now,
                'updated_at' => $now,
            ],
            [
                'organization_id' => $orgId,
                'indicator' => 'evilbot/2.0',
                'indicator_type' => 'user_agent',
                'source' => 'custom',
                'severity' => 2,
                'tags' => json_encode(['bot', 'credential-stuffing']),
                'created_at' => $now,
                'updated_at' => $now,
            ],
        ]);
    }
}
