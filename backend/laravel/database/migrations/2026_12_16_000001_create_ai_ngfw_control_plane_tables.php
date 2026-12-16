<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('organizations', function (Blueprint $table) {
            $table->id();
            $table->string('name');
            $table->string('slug')->unique();
            $table->timestamps();
        });

        Schema::table('users', function (Blueprint $table) {
            $table->foreignId('organization_id')->nullable()->after('id')->constrained('organizations')->nullOnDelete();
            $table->string('role', 32)->default('viewer')->after('password');
            $table->string('api_token_hash', 64)->nullable()->unique()->after('role');
            $table->timestamp('token_expires_at')->nullable()->after('api_token_hash');
        });

        Schema::create('firewall_nodes', function (Blueprint $table) {
            $table->id();
            $table->foreignId('organization_id')->constrained('organizations')->cascadeOnDelete();
            $table->string('name');
            $table->string('hostname');
            $table->string('region', 64)->default('local-lab');
            $table->string('status', 32)->default('registered');
            $table->string('enforced_policy_version', 64)->default('0.3.1');
            $table->string('token_hash', 64)->unique();
            $table->timestamp('last_heartbeat_at')->nullable();
            $table->json('metadata')->nullable();
            $table->timestamps();
        });

        Schema::create('protected_networks', function (Blueprint $table) {
            $table->id();
            $table->foreignId('organization_id')->constrained('organizations')->cascadeOnDelete();
            $table->foreignId('firewall_node_id')->nullable()->constrained('firewall_nodes')->nullOnDelete();
            $table->string('name');
            $table->string('cidr', 64);
            $table->string('zone', 32)->default('protected');
            $table->timestamps();
        });

        Schema::create('security_events', function (Blueprint $table) {
            $table->id();
            $table->foreignId('organization_id')->constrained('organizations')->cascadeOnDelete();
            $table->string('event_id', 80)->unique();
            $table->string('correlation_id', 64)->index();
            $table->string('source_sensor', 32)->index();
            $table->string('event_type', 64)->index();
            $table->unsignedTinyInteger('severity')->default(1);
            $table->timestamp('occurred_at')->index();
            $table->string('src_ip', 64)->nullable();
            $table->unsignedInteger('src_port')->nullable();
            $table->string('dst_ip', 64)->nullable();
            $table->unsignedInteger('dst_port')->nullable();
            $table->string('protocol', 16)->nullable();
            $table->string('signature')->nullable();
            $table->json('metadata')->nullable();
            $table->json('provenance')->nullable();
            $table->timestamps();
        });

        Schema::create('incidents', function (Blueprint $table) {
            $table->id();
            $table->foreignId('organization_id')->constrained('organizations')->cascadeOnDelete();
            $table->string('incident_key', 64)->unique();
            $table->string('title');
            $table->string('severity', 32)->default('medium');
            $table->string('status', 32)->default('open');
            $table->text('summary')->nullable();
            $table->json('llm_report')->nullable();
            $table->timestamps();
        });

        Schema::create('ai_predictions', function (Blueprint $table) {
            $table->id();
            $table->foreignId('organization_id')->constrained('organizations')->cascadeOnDelete();
            $table->string('flow_id', 64)->index();
            $table->string('model', 64);
            $table->string('model_version', 32);
            $table->decimal('anomaly_score', 6, 4);
            $table->string('classification', 32);
            $table->decimal('confidence', 6, 4)->nullable();
            $table->string('action', 32);
            $table->timestamps();
        });

        Schema::create('threat_intelligence', function (Blueprint $table) {
            $table->id();
            $table->foreignId('organization_id')->constrained('organizations')->cascadeOnDelete();
            $table->string('indicator');
            $table->string('indicator_type', 32);
            $table->string('source', 64);
            $table->string('severity', 32)->default('medium');
            $table->json('tags')->nullable();
            $table->timestamps();
        });

        Schema::create('ai_models', function (Blueprint $table) {
            $table->id();
            $table->string('name', 64);
            $table->string('version', 32);
            $table->string('artifact_sha256', 64);
            $table->boolean('signature_verified')->default(true);
            $table->string('status', 32)->default('active');
            $table->json('metrics')->nullable();
            $table->timestamps();
            $table->unique(['name', 'version']);
        });

        Schema::create('firewall_policies', function (Blueprint $table) {
            $table->id();
            $table->foreignId('organization_id')->constrained('organizations')->cascadeOnDelete();
            $table->string('policy_id', 64);
            $table->string('version', 32);
            $table->string('status', 32)->default('draft');
            $table->text('description')->nullable();
            $table->json('rules');
            $table->unsignedBigInteger('previous_policy_id')->nullable();
            $table->foreignId('created_by')->nullable()->constrained('users')->nullOnDelete();
            $table->foreignId('approved_by')->nullable()->constrained('users')->nullOnDelete();
            $table->timestamp('approved_at')->nullable();
            $table->timestamp('deployed_at')->nullable();
            $table->string('signature_sha256', 64)->nullable();
            $table->timestamps();
        });

        Schema::create('audit_logs', function (Blueprint $table) {
            $table->id();
            $table->foreignId('organization_id')->nullable()->constrained('organizations')->nullOnDelete();
            $table->string('actor_type', 32);
            $table->string('actor_id', 64);
            $table->string('action', 64)->index();
            $table->string('target_type', 64)->nullable();
            $table->string('target_id', 64)->nullable();
            $table->json('details')->nullable();
            $table->timestamp('created_at')->useCurrent();
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('audit_logs');
        Schema::dropIfExists('firewall_policies');
        Schema::dropIfExists('ai_models');
        Schema::dropIfExists('threat_intelligence');
        Schema::dropIfExists('ai_predictions');
        Schema::dropIfExists('incidents');
        Schema::dropIfExists('security_events');
        Schema::dropIfExists('protected_networks');
        Schema::dropIfExists('firewall_nodes');
        Schema::table('users', function (Blueprint $table) {
            $table->dropConstrainedForeignId('organization_id');
            $table->dropColumn(['role', 'api_token_hash', 'token_expires_at']);
        });
        Schema::dropIfExists('organizations');
    }
};

