<?php

namespace App\Support;

use Illuminate\Support\Facades\DB;

class AuditRecorder
{
    public static function record(
        ?int $organizationId,
        string $actorType,
        string $actorId,
        string $action,
        ?string $targetType = null,
        ?string $targetId = null,
        array $details = [],
    ): void {
        DB::table('audit_logs')->insert([
            'organization_id' => $organizationId,
            'actor_type' => $actorType,
            'actor_id' => $actorId,
            'action' => $action,
            'target_type' => $targetType,
            'target_id' => $targetId,
            'details' => json_encode($details),
            'created_at' => now(),
        ]);
    }
}

