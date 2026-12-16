<?php

namespace App\Http\Controllers\Api\V1;

use App\Http\Controllers\Controller;
use App\Support\AuditRecorder;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;

class TelemetryController extends Controller
{
    public function overview(Request $request): JsonResponse
    {
        $orgId = $request->attributes->get('organization_id');
        return response()->json([
            'counts' => [
                'nodes_online' => DB::table('firewall_nodes')->where('organization_id', $orgId)->where('status', 'online')->count(),
                'protected_networks' => DB::table('protected_networks')->where('organization_id', $orgId)->count(),
                'events_total' => DB::table('security_events')->where('organization_id', $orgId)->count(),
                'alerts_total' => DB::table('security_events')->where('organization_id', $orgId)->where('event_type', 'alert')->count(),
                'open_incidents' => DB::table('incidents')->where('organization_id', $orgId)->where('status', 'open')->count(),
                'predictions_total' => DB::table('ai_predictions')->where('organization_id', $orgId)->count(),
                'policies_total' => DB::table('firewall_policies')->where('organization_id', $orgId)->count(),
                'audit_logs_total' => DB::table('audit_logs')->where('organization_id', $orgId)->count(),
            ],
            'graduated_response_level' => DB::table('incidents')->where('organization_id', $orgId)->where('status', 'open')->exists() ? 2 : 0,
            'active_policy' => DB::table('firewall_policies')->where('organization_id', $orgId)->where('status', 'deployed')->first(['id', 'policy_id', 'version', 'deployed_at']),
        ]);
    }

    public function ingest(Request $request): JsonResponse
    {
        $orgId = $request->attributes->get('organization_id');
        $gateway = $request->attributes->get('auth_gateway');
        $user = $request->attributes->get('auth_user');

        $validated = $request->validate([
            'events' => ['required', 'array', 'min:1', 'max:100'],
            'events.*.event_id' => ['required', 'string', 'max:80'],
            'events.*.correlation_id' => ['required', 'string', 'max:64'],
            'events.*.source_sensor' => ['required', 'string', 'in:suricata,zeek,gateway'],
            'events.*.event_type' => ['required', 'string', 'max:64'],
            'events.*.severity' => ['nullable', 'integer', 'between:1,4'],
            'events.*.occurred_at' => ['required', 'date'],
            'events.*.src_ip' => ['nullable', 'ip'],
            'events.*.src_port' => ['nullable', 'integer', 'between:0,65535'],
            'events.*.dst_ip' => ['nullable', 'ip'],
            'events.*.dst_port' => ['nullable', 'integer', 'between:0,65535'],
            'events.*.protocol' => ['nullable', 'string', 'max:16'],
            'events.*.signature' => ['nullable', 'string', 'max:255'],
            'events.*.metadata' => ['nullable', 'array'],
            'events.*.provenance' => ['nullable', 'array'],
        ]);

        $inserted = 0;
        $duplicates = 0;
        $now = now();

        foreach ($validated['events'] as $ev) {
            if (DB::table('security_events')->where('event_id', $ev['event_id'])->exists()) {
                $duplicates++;
                continue;
            }

            $severity = (int) ($ev['severity'] ?? 1);
            DB::table('security_events')->insert([
                'organization_id' => $orgId,
                'event_id' => $ev['event_id'],
                'correlation_id' => $ev['correlation_id'],
                'source_sensor' => $ev['source_sensor'],
                'event_type' => $ev['event_type'],
                'severity' => $severity,
                'occurred_at' => date('Y-m-d H:i:s', strtotime($ev['occurred_at'])),
                'src_ip' => $ev['src_ip'] ?? null,
                'src_port' => $ev['src_port'] ?? null,
                'dst_ip' => $ev['dst_ip'] ?? null,
                'dst_port' => $ev['dst_port'] ?? null,
                'protocol' => $ev['protocol'] ?? null,
                'signature' => $ev['signature'] ?? null,
                'metadata' => json_encode($ev['metadata'] ?? []),
                'provenance' => json_encode($ev['provenance'] ?? []),
                'created_at' => $now,
                'updated_at' => $now,
            ]);
            $inserted++;

            if ($ev['event_type'] === 'alert' || $severity >= 3) {
                $incKey = 'inc_' . substr(hash('sha256', $ev['correlation_id']), 0, 16);
                if (! DB::table('incidents')->where('incident_key', $incKey)->exists()) {
                    DB::table('incidents')->insert([
                        'organization_id' => $orgId,
                        'incident_key' => $incKey,
                        'title' => $ev['signature'] ?? 'Correlated security alert',
                        'severity' => $severity >= 3 ? 'high' : 'medium',
                        'status' => 'open',
                        'summary' => "Triggered by {$ev['source_sensor']} event {$ev['event_id']}",
                        'created_at' => $now,
                        'updated_at' => $now,
                    ]);
                }
            }
        }

        AuditRecorder::record(
            $orgId,
            $gateway ? 'gateway' : 'human',
            (string) ($gateway?->id ?? $user?->id ?? 'system'),
            'events_ingested',
            'security_events',
            null,
            ['inserted' => $inserted, 'duplicates' => $duplicates]
        );

        return response()->json([
            'inserted' => $inserted,
            'duplicates' => $duplicates,
        ], 201);
    }

    public function events(Request $request): JsonResponse
    {
        $orgId = $request->attributes->get('organization_id');
        $query = DB::table('security_events')->where('organization_id', $orgId);
        if ($sensor = $request->query('sensor')) {
            $query->where('source_sensor', $sensor);
        }
        if ($type = $request->query('event_type')) {
            $query->where('event_type', $type);
        }

        $events = $query->orderByDesc('occurred_at')->limit(100)->get()->map(function ($row) {
            $row->metadata = $row->metadata ? json_decode($row->metadata, true) : null;
            $row->provenance = $row->provenance ? json_decode($row->provenance, true) : null;
            return $row;
        });

        return response()->json(['events' => $events]);
    }

    public function incidents(Request $request): JsonResponse
    {
        $orgId = $request->attributes->get('organization_id');
        $rows = DB::table('incidents')->where('organization_id', $orgId)->orderByDesc('id')->get()->map(function ($row) {
            $row->llm_report = $row->llm_report ? json_decode($row->llm_report, true) : null;
            return $row;
        });

        return response()->json(['incidents' => $rows]);
    }

    public function showIncident(Request $request, int $id): JsonResponse
    {
        $orgId = $request->attributes->get('organization_id');
        $inc = DB::table('incidents')->where('id', $id)->where('organization_id', $orgId)->first();
        if (! $inc) {
            return response()->json(['error' => 'Incident not found'], 404);
        }
        $inc->llm_report = $inc->llm_report ? json_decode($inc->llm_report, true) : null;
        $relatedEvents = DB::table('security_events')->where('organization_id', $orgId)->orderByDesc('occurred_at')->limit(10)->get();

        return response()->json(['incident' => $inc, 'events' => $relatedEvents]);
    }

    public function networks(Request $request): JsonResponse
    {
        $orgId = $request->attributes->get('organization_id');
        return response()->json([
            'networks' => DB::table('protected_networks')->where('organization_id', $orgId)->orderBy('id')->get(),
        ]);
    }

    public function threatIntel(Request $request): JsonResponse
    {
        $orgId = $request->attributes->get('organization_id');
        $rows = DB::table('threat_intelligence')->where('organization_id', $orgId)->orderByDesc('id')->get()->map(function ($r) {
            $r->tags = $r->tags ? json_decode($r->tags, true) : [];
            return $r;
        });
        return response()->json(['indicators' => $rows]);
    }

    public function models(): JsonResponse
    {
        $rows = DB::table('ai_models')->orderBy('id')->get()->map(function ($m) {
            $m->metrics = $m->metrics ? json_decode($m->metrics, true) : null;
            return $m;
        });
        return response()->json(['models' => $rows]);
    }

    public function predictions(Request $request): JsonResponse
    {
        $orgId = $request->attributes->get('organization_id');
        return response()->json([
            'predictions' => DB::table('ai_predictions')->where('organization_id', $orgId)->orderByDesc('id')->limit(50)->get(),
        ]);
    }

    public function auditLogs(Request $request): JsonResponse
    {
        $orgId = $request->attributes->get('organization_id');
        $logs = DB::table('audit_logs')->where('organization_id', $orgId)->orderByDesc('id')->limit(100)->get()->map(function ($log) {
            $log->details = $log->details ? json_decode($log->details, true) : null;
            return $log;
        });
        return response()->json(['audit_logs' => $logs]);
    }

    public function exportReport(Request $request): JsonResponse
    {
        $orgId = $request->attributes->get('organization_id');
        return response()->json([
            'generated_at' => now()->toIso8601String(),
            'incidents' => DB::table('incidents')->where('organization_id', $orgId)->get(),
            'policies' => DB::table('firewall_policies')->where('organization_id', $orgId)->get(['policy_id', 'version', 'status', 'deployed_at']),
            'models' => DB::table('ai_models')->get(['name', 'version', 'signature_verified', 'status']),
        ]);
    }
}

