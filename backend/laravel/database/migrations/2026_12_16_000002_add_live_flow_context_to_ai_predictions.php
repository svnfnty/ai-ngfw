<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::table('ai_predictions', function (Blueprint $table) {
            $table->string('source', 32)->default('manual')->after('action');
            $table->string('src_ip', 45)->nullable()->after('source');
            $table->string('dst_ip', 45)->nullable()->after('src_ip');
            $table->unsignedSmallInteger('dst_port')->nullable()->after('dst_ip');
            $table->json('flow_meta')->nullable()->after('dst_port');
        });
    }

    public function down(): void
    {
        Schema::table('ai_predictions', function (Blueprint $table) {
            $table->dropColumn(['source', 'src_ip', 'dst_ip', 'dst_port', 'flow_meta']);
        });
    }
};
