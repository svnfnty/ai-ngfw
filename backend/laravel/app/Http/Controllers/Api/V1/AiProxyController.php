<?php

namespace App\Http\Controllers\Api\V1;

use App\Http\Controllers\Controller;
use App\Support\AuditRecorder;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Arr;

class AiProxyController extends Controller
{
    private const ML_FIELDS = [
        'flow_id',
        'duration_sec',
        'src_packets',
        'dst_packets',
        'src_bytes',
        'dst_bytes',
        'protocol',
        'dst_port',
        'conn_freq_window',
        'failed_conn_ratio',
        'dns_query_count',
        'dns_avg_qname_len',
    ];

    public function predict(Request $request): JsonResponse
    {
        $user = $request->attributes->get('auth_user');
        $validated = $request->validate([
            'flow_id' => ['required', 'string', 'max:64'],
            'duration_sec' => ['nullable', 'numeric', 'min:0'],
            'src_packets' => ['nullable', 'numeric', 'min:0'],
            'dst_packets' => ['nullable', 'numeric', 'min:0'],
            'src_bytes' => ['nullable', 'numeric', 'min:0'],
            'dst_bytes' => ['nullable', 'numeric', 'min:0'],
            'protocol' => ['nullable', 'string', 'max:16'],
            'dst_port' => ['nullable', 'integer', 'between:0,65535'],
            'conn_freq_window' => ['nullable', 'numeric', 'min:0'],
            'failed_conn_ratio' => ['nullable', 'numeric', 'between:0,1'],
        ]);

        $prediction = $this->scoreFlow($validated);
        $this->storePrediction($user->organization_id, $prediction, 'manual', $validated);

        AuditRecorder::record(
            $user->organization_id,
            'human',
            (string) $user->id,
            'ai_prediction_requested',
            'flow',
            $prediction['flow_id'],
            ['model' => $prediction['model'], 'classification' => $prediction['classification']]
        );

        return response()->json($prediction);
    }

    /**
     * Gateway-authenticated live flow scoring: the WAF sensor posts every inspected HTTP request here
     * so the ML anomaly engine continuously evaluates live traffic instead of only on manual clicks.
     */
    public function gatewayPredict(Request $request): JsonResponse
    {
        $orgId = $request->attributes->get('organization_id');
        $gateway = $request->attributes->get('auth_gateway');

        $validated = $request->validate([
            'flow_id' => ['required', 'string', 'max:64'],
            'correlation_id' => ['nullable', 'string', 'max:64'],
            'duration_sec' => ['nullable', 'numeric', 'min:0'],
            'src_packets' => ['nullable', 'numeric', 'min:0'],
            'dst_packets' => ['nullable', 'numeric', 'min:0'],
            'src_bytes' => ['nullable', 'numeric', 'min:0'],
            'dst_bytes' => ['nullable', 'numeric', 'min:0'],
            'protocol' => ['nullable', 'string', 'max:16'],
            'dst_port' => ['nullable', 'integer', 'between:0,65535'],
            'conn_freq_window' => ['nullable', 'numeric', 'min:0'],
            'failed_conn_ratio' => ['nullable', 'numeric', 'between:0,1'],
            'dns_query_count' => ['nullable', 'numeric', 'min:0'],
            'dns_avg_qname_len' => ['nullable', 'numeric', 'min:0'],
            'src_ip' => ['nullable', 'ip'],
            'dst_ip' => ['nullable', 'ip'],
            'flow_meta' => ['nullable', 'array'],
        ]);

        $prediction = $this->scoreFlow($validated);
        $this->storePrediction($orgId, $prediction, 'live_waf', $validated);

        $alerted = false;
        if (($prediction['classification'] ?? '') === 'suspicious') {
            $alerted = $this->recordMlAnomalyAlert($orgId, $validated, $prediction);
        }

        AuditRecorder::record(
            $orgId,
            'gateway',
            (string) ($gateway?->id ?? 'system'),
            'ai_live_flow_scored',
            'flow',
            $prediction['flow_id'],
            [
                'source' => 'live_waf',
                'classification' => $prediction['classification'],
                'src_ip' => $validated['src_ip'] ?? null,
                'alert_event_created' => $alerted,
            ]
        );

        return response()->json(
            $prediction + ['source' => 'live_waf', 'alert_event_created' => $alerted],
            201
        );
    }

    /**
     * Score a flow through the FastAPI ML inference service, with deterministic fallback when offline.
     */
    private function scoreFlow(array $validated): array
    {
        $mlUrl = env('AI_NGFW_ML_URL');
        $prediction = null;

        if ($mlUrl) {
            try {
                $resp = Http::timeout(5)
                    ->withHeaders(['X-API-Key' => env('AI_NGFW_INFERENCE_API_KEY', 'dev-lab-inference-key')])
                    ->post(rtrim($mlUrl, '/') . '/predict', Arr::only($validated, self::ML_FIELDS));
                if ($resp->successful()) {
                    $prediction = $resp->json();
                }
            } catch (\Throwable) {
                $prediction = null;
            }
        }

        if (! $prediction) {
            // Deterministic fallback scoring when ML service is offline (advisory only)
            $failed = (float) ($validated['failed_conn_ratio'] ?? 0.0);
            $freq = (float) ($validated['conn_freq_window'] ?? 1.0);
            $score = min(1.0, round(0.15 + ($failed * 0.55) + min(0.3, $freq / 500.0), 4));
            $suspicious = $score >= 0.65;
            $prediction = [
                'flow_id' => $validated['flow_id'],
                'model' => 'isolation-forest-fallback',
                'model_version' => '0.1.0',
                'anomaly_score' => $score,
                'classification' => $suspicious ? 'suspicious' : 'benign',
                'confidence' => null,
                'action' => $suspicious ? 'alert' : 'allow',
            ];
        }

        return $prediction;
    }

    private function storePrediction(int $orgId, array $prediction, string $source, array $context): void
    {
        $flowMeta = null;
        if ($source === 'live_waf') {
            $flowMeta = json_encode(array_merge($context['flow_meta'] ?? [], [
                'conn_freq_window' => $context['conn_freq_window'] ?? null,
                'failed_conn_ratio' => $context['failed_conn_ratio'] ?? null,
                'dns_query_count' => $context['dns_query_count'] ?? 0,
            ]));
        }

        DB::table('ai_predictions')->insert([
            'organization_id' => $orgId,
            'flow_id' => $prediction['flow_id'],
            'model' => $prediction['model'],
            'model_version' => $prediction['model_version'],
            'anomaly_score' => $prediction['anomaly_score'],
            'classification' => $prediction['classification'],
            'confidence' => $prediction['confidence'],
            'action' => $prediction['action'],
            'source' => $source,
            'src_ip' => $source === 'live_waf' ? ($context['src_ip'] ?? null) : null,
            'dst_ip' => $source === 'live_waf' ? ($context['dst_ip'] ?? null) : null,
            'dst_port' => $source === 'live_waf' ? ($context['dst_port'] ?? null) : null,
            'flow_meta' => $flowMeta,
            'created_at' => now(),
            'updated_at' => now(),
        ]);
    }

    /**
     * Raise an advisory ML alert event (and incident if needed) for suspicious live traffic.
     * Deduplicated per source IP/5 minutes so anomaly alerts stay actionable rather than noisy.
     */
    private function recordMlAnomalyAlert(int $orgId, array $flow, array $prediction): bool
    {
        $srcIp = $flow['src_ip'] ?? null;

        $recent = DB::table('security_events')
            ->where('organization_id', $orgId)
            ->where('signature', 'like', 'AI-NGFW ML Anomaly%')
            ->when($srcIp, fn ($q) => $q->where('src_ip', $srcIp))
            ->where('occurred_at', '>=', now()->subMinutes(5))
            ->exists();
        if ($recent) {
            return false;
        }

        $now = now();
        $score = round((float) $prediction['anomaly_score'], 4);
        $signature = "AI-NGFW ML Anomaly Detected (score {$score})";
        $flowId = (string) $prediction['flow_id'];
        $correlationId = $flow['correlation_id']
            ?? ('corr_ml_' . substr(hash('sha256', $flowId), 0, 12));
        $eventId = 'evt_ml_' . bin2hex(random_bytes(6));

        DB::table('security_events')->insert([
            'organization_id' => $orgId,
            'event_id' => $eventId,
            'correlation_id' => $correlationId,
            'source_sensor' => 'gateway',
            'event_type' => 'alert',
            'severity' => 2,
            'occurred_at' => $now,
            'src_ip' => $srcIp,
            'dst_ip' => $flow['dst_ip'] ?? null,
            'dst_port' => $flow['dst_port'] ?? null,
            'protocol' => $flow['protocol'] ?? 'tcp',
            'signature' => $signature,
            'metadata' => json_encode([
                'ml' => [
                    'flow_id' => $flowId,
                    'model' => $prediction['model'],
                    'model_version' => $prediction['model_version'],
                    'anomaly_score' => $prediction['anomaly_score'],
                    'classification' => $prediction['classification'],
                    'action' => $prediction['action'],
                    'conn_freq_window' => $flow['conn_freq_window'] ?? null,
                    'failed_conn_ratio' => $flow['failed_conn_ratio'] ?? null,
                ],
                'flow' => $flow['flow_meta'] ?? [],
            ]),
            'provenance' => json_encode([
                'sensor' => 'ai-ngfw-ml-inference',
                'mode' => 'live_flow_scoring',
            ]),
            'created_at' => $now,
            'updated_at' => $now,
        ]);

        $incKey = 'inc_' . substr(hash('sha256', $correlationId), 0, 16);
        if (! DB::table('incidents')->where('incident_key', $incKey)->exists()) {
            DB::table('incidents')->insert([
                'organization_id' => $orgId,
                'incident_key' => $incKey,
                'title' => $signature,
                'severity' => 'medium',
                'status' => 'open',
                'summary' => "Live ML anomaly scoring flagged flow {$flowId} from " . ($srcIp ?? 'unknown source') . ' (advisory)',
                'created_at' => $now,
                'updated_at' => $now,
            ]);
        }

        return true;
    }

    public function analyze(Request $request): JsonResponse
    {
        $user = $request->attributes->get('auth_user');
        $validated = $request->validate([
            'incident_id' => ['required', 'string', 'max:64'],
            'events' => ['nullable', 'array', 'max:25'],
        ]);

        $events = $validated['events'] ?? null;
        if ($events === null) {
            $events = [];
            $incident = DB::table('incidents')
                ->where('organization_id', $user->organization_id)
                ->where('incident_key', $validated['incident_id'])
                ->first();

            // Incident summaries retain the event that opened the incident.
            // Use its correlation ID so analysis receives relevant evidence,
            // instead of unrelated recent events from the whole organization.
            if ($incident && preg_match('/\b(?:event|flow)\s+([A-Za-z0-9_.:-]{1,80})\b/i', (string) $incident->summary, $matches)) {
                $trigger = DB::table('security_events')
                    ->where('organization_id', $user->organization_id)
                    ->where('event_id', $matches[1])
                    ->first();
                if ($trigger) {
                    $query = DB::table('security_events')
                        ->where('organization_id', $user->organization_id);
                    if ($trigger->correlation_id) {
                        $query->where('correlation_id', $trigger->correlation_id);
                    } else {
                        $query->where('event_id', $trigger->event_id);
                    }
                    $events = $query->orderBy('occurred_at')->limit(25)
                        ->get()->map(fn ($e) => (array) $e)->all();
                }
            }

            if (empty($events)) {
                $events = DB::table('security_events')
                    ->where('organization_id', $user->organization_id)
                    ->orderByDesc('occurred_at')
                    ->limit(10)
                    ->get()
                    ->map(fn ($e) => (array) $e)
                    ->all();
            }
        }

        if (empty($events)) {
            return response()->json(['error' => 'No evidence events available for analysis'], 422);
        }

        $analystUrl = env('AI_NGFW_ANALYST_URL');
        $result = null;

        if ($analystUrl) {
            try {
                // Free hosted models can take over a minute to return a complete analysis.
                $resp = Http::timeout(125)
                    ->withHeaders(['X-API-Key' => env('AI_NGFW_ANALYST_API_KEY', 'dev-lab-analyst-key')])
                    ->post(rtrim($analystUrl, '/') . '/analyze', [
                        'incident_id' => $validated['incident_id'],
                        'events' => $events,
                    ]);
                if ($resp->successful()) {
                    $result = $resp->json();
                }
            } catch (\Throwable) {
                $result = null;
            }
        }

        if (! $result) {
            $eventIds = array_values(array_filter(array_map(fn ($e) => $e['event_id'] ?? null, $events)));
            $result = [
                'report' => [
                    'incident_id' => $validated['incident_id'],
                    'summary' => 'Evidence-grounded summary across ' . count($eventIds) . ' telemetry event(s).',
                    'severity' => 'medium',
                    'correlated_event_ids' => $eventIds,
                    'investigative_steps' => [
                        'Inspect correlated Zeek connection logs for primary event ' . ($eventIds[0] ?? 'unknown'),
                        'Verify source IP legitimacy before approving any mitigation policy.',
                    ],
                    'limitations' => 'Generated by control-plane advisory fallback while external LLM service is offline.',
                    'model_name' => 'control-plane-fallback',
                    'prompt_version' => '0.6.0',
                ],
                'recommendation' => null,
            ];
        }

        DB::table('incidents')
            ->where('organization_id', $user->organization_id)
            ->where('incident_key', $validated['incident_id'])
            ->update(['llm_report' => json_encode($result['report']), 'updated_at' => now()]);

        AuditRecorder::record(
            $user->organization_id,
            'human',
            (string) $user->id,
            'ai_incident_analyzed',
            'incident',
            $validated['incident_id'],
            ['model' => $result['report']['model_name'] ?? 'unknown']
        );

        return response()->json($result);
    }
}
