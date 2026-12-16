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
        if ($severity = $request->query('severity_min')) {
            $query->where('severity', '>=', (int) $severity);
        }
        if ($q = trim((string) $request->query('q', ''))) {
            $like = '%' . mb_strtolower($q) . '%';
            $query->where(function ($sub) use ($like) {
                $sub->whereRaw('LOWER(event_id) LIKE ?', [$like])
                    ->orWhereRaw("LOWER(COALESCE(signature, '')) LIKE ?", [$like])
                    ->orWhereRaw("LOWER(COALESCE(src_ip, '')) LIKE ?", [$like])
                    ->orWhereRaw("LOWER(COALESCE(dst_ip, '')) LIKE ?", [$like])
                    ->orWhereRaw('LOWER(event_type) LIKE ?', [$like]);
            });
        }
        $query->orderByDesc('occurred_at')->orderByDesc('id');

        [$rows, $pagination] = $this->paginateQuery($request, $query, 25);
        $events = $rows->map(function ($row) {
            $row->metadata = $row->metadata ? json_decode($row->metadata, true) : null;
            $row->provenance = $row->provenance ? json_decode($row->provenance, true) : null;
            return $row;
        });

        $sensorRows = DB::table('security_events')
            ->where('organization_id', $orgId)
            ->selectRaw('source_sensor, COUNT(*) as total, SUM(CASE WHEN severity <= 1 THEN 1 ELSE 0 END) as info, SUM(CASE WHEN severity >= 2 THEN 1 ELSE 0 END) as alerts')
            ->groupBy('source_sensor')
            ->get();

        $bySensor = [
            'suricata' => ['total' => 0, 'info' => 0, 'alerts' => 0],
            'zeek' => ['total' => 0, 'info' => 0, 'alerts' => 0],
            'gateway' => ['total' => 0, 'info' => 0, 'alerts' => 0],
        ];
        $summaryTotal = 0;
        foreach ($sensorRows as $row) {
            $entry = [
                'total' => (int) $row->total,
                'info' => (int) $row->info,
                'alerts' => (int) $row->alerts,
            ];
            $bySensor[$row->source_sensor] = $entry;
            $summaryTotal += $entry['total'];
        }

        return response()->json([
            'events' => $events,
            'pagination' => $pagination,
            'summary' => [
                'total' => $summaryTotal,
                'by_sensor' => $bySensor,
            ],
        ]);
    }

    public function incidents(Request $request): JsonResponse
    {
        $orgId = $request->attributes->get('organization_id');
        $query = DB::table('incidents')->where('organization_id', $orgId)->orderByDesc('id');
        [$rows, $pagination] = $this->paginateQuery($request, $query, 25);
        $rows = $rows->map(function ($row) {
            $row->llm_report = $row->llm_report ? json_decode($row->llm_report, true) : null;
            return $row;
        });

        return response()->json(['incidents' => $rows, 'pagination' => $pagination]);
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
        $query = DB::table('protected_networks')->where('organization_id', $orgId)->orderByDesc('id');
        [$rows, $pagination] = $this->paginateQuery($request, $query, 25);

        return response()->json(['networks' => $rows, 'pagination' => $pagination]);
    }

    public function storeNetwork(Request $request): JsonResponse
    {
        $user = $request->attributes->get('auth_user');
        $orgId = $request->attributes->get('organization_id');

        $validated = $request->validate([
            'name' => ['required', 'string', 'max:255'],
            'cidr' => [
                'required',
                'string',
                'max:64',
                function (string $attribute, mixed $value, \Closure $fail) {
                    if (! preg_match('/^([0-9a-fA-F:.]+)\/(\d{1,3})$/', (string) $value, $matches)) {
                        $fail('CIDR must include an IP address and prefix length (example: 172.28.20.0/24).');
                        return;
                    }
                    $packed = @inet_pton($matches[1]);
                    if ($packed === false) {
                        $fail('CIDR address is not a valid IPv4 or IPv6 address.');
                        return;
                    }
                    $prefix = (int) $matches[2];
                    $max = strlen($packed) === 4 ? 32 : 128;
                    if ($prefix > $max) {
                        $fail("CIDR prefix must be between 0 and {$max}.");
                    }
                },
            ],
            'zone' => ['required', 'string', 'in:protected,untrusted,dmz'],
            'firewall_node_id' => ['nullable', 'integer'],
        ]);

        $cidr = trim($validated['cidr']);
        if (DB::table('protected_networks')->where('organization_id', $orgId)->where('cidr', $cidr)->exists()) {
            return response()->json(['error' => 'This CIDR is already registered in this organization'], 422);
        }

        $nodeId = $validated['firewall_node_id'] ?? null;
        if ($nodeId !== null) {
            $node = DB::table('firewall_nodes')->where('id', $nodeId)->where('organization_id', $orgId)->first();
            if (! $node) {
                return response()->json(['error' => 'Selected gateway node was not found'], 422);
            }
        }

        $now = now();
        $id = DB::table('protected_networks')->insertGetId([
            'organization_id' => $orgId,
            'firewall_node_id' => $nodeId,
            'name' => $validated['name'],
            'cidr' => $cidr,
            'zone' => $validated['zone'],
            'created_at' => $now,
            'updated_at' => $now,
        ]);

        AuditRecorder::record(
            $orgId,
            'human',
            (string) $user->id,
            'protected_network_registered',
            'protected_network',
            (string) $id,
            ['name' => $validated['name'], 'cidr' => $cidr, 'zone' => $validated['zone'], 'firewall_node_id' => $nodeId]
        );

        return response()->json([
            'network' => DB::table('protected_networks')->where('id', $id)->first(),
        ], 201);
    }

    public function threatIntel(Request $request): JsonResponse
    {
        $orgId = $request->attributes->get('organization_id');
        $query = DB::table('threat_intelligence')->where('organization_id', $orgId)->orderByDesc('id');
        [$rows, $pagination] = $this->paginateQuery($request, $query, 25);
        $rows = $rows->map(function ($r) {
            $r->tags = $r->tags ? json_decode($r->tags, true) : [];
            return $r;
        });

        return response()->json(['indicators' => $rows, 'pagination' => $pagination]);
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
        $page = max(1, (int) $request->query('page', 1));
        $perPage = max(1, min(100, (int) $request->query('per_page', 25)));

        $base = DB::table('ai_predictions')->where('organization_id', $orgId);
        $total = (clone $base)->count();
        $totalPages = max(1, (int) ceil($total / $perPage));
        $page = min($page, $totalPages);

        $rows = (clone $base)
            ->orderByDesc('id')
            ->forPage($page, $perPage)
            ->get()
            ->map(function ($row) {
                $row->flow_meta = $row->flow_meta ? json_decode($row->flow_meta, true) : null;
                return $row;
            });

        $liveBase = (clone $base)->where('source', 'live_waf');

        return response()->json([
            'predictions' => $rows,
            'pagination' => [
                'page' => $page,
                'per_page' => $perPage,
                'total' => $total,
                'total_pages' => $totalPages,
            ],
            'stats' => [
                'live_total' => (clone $liveBase)->count(),
                'suspicious_live_total' => (clone $liveBase)->where('classification', 'suspicious')->count(),
                'latest_live_score' => (clone $liveBase)->orderByDesc('id')->value('anomaly_score'),
                'benign_total' => (clone $base)->where('classification', 'benign')->count(),
                'suspicious_total' => (clone $base)->where('classification', '!=', 'benign')->count(),
            ],
        ]);
    }

    public function auditLogs(Request $request): JsonResponse
    {
        $orgId = $request->attributes->get('organization_id');
        $query = DB::table('audit_logs')->where('organization_id', $orgId)->orderByDesc('id');
        [$rows, $pagination] = $this->paginateQuery($request, $query, 25);
        $logs = $rows->map(function ($log) {
            $log->details = $log->details ? json_decode($log->details, true) : null;
            return $log;
        });

        return response()->json(['audit_logs' => $logs, 'pagination' => $pagination]);
    }

    private function paginateQuery(Request $request, $query, int $defaultPerPage = 25): array
    {
        $page = max(1, (int) $request->query('page', 1));
        $perPage = max(1, min(100, (int) $request->query('per_page', $defaultPerPage)));
        $total = (clone $query)->reorder()->count();
        $totalPages = max(1, (int) ceil($total / $perPage));
        $page = min($page, $totalPages);
        $rows = (clone $query)->forPage($page, $perPage)->get();

        return [
            $rows,
            [
                'page' => $page,
                'per_page' => $perPage,
                'total' => $total,
                'total_pages' => $totalPages,
            ],
        ];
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

