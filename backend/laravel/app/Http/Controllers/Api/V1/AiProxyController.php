<?php

namespace App\Http\Controllers\Api\V1;

use App\Http\Controllers\Controller;
use App\Support\AuditRecorder;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;

class AiProxyController extends Controller
{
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

        $mlUrl = env('AI_NGFW_ML_URL');
        $prediction = null;

        if ($mlUrl) {
            try {
                $resp = Http::timeout(5)
                    ->withHeaders(['X-API-Key' => env('AI_NGFW_INFERENCE_API_KEY', 'dev-lab-inference-key')])
                    ->post(rtrim($mlUrl, '/') . '/predict', $validated);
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

        DB::table('ai_predictions')->insert([
            'organization_id' => $user->organization_id,
            'flow_id' => $prediction['flow_id'],
            'model' => $prediction['model'],
            'model_version' => $prediction['model_version'],
            'anomaly_score' => $prediction['anomaly_score'],
            'classification' => $prediction['classification'],
            'confidence' => $prediction['confidence'],
            'action' => $prediction['action'],
            'created_at' => now(),
            'updated_at' => now(),
        ]);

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

    public function analyze(Request $request): JsonResponse
    {
        $user = $request->attributes->get('auth_user');
        $validated = $request->validate([
            'incident_id' => ['required', 'string', 'max:64'],
            'events' => ['nullable', 'array', 'max:25'],
        ]);

        $events = $validated['events'] ?? DB::table('security_events')
            ->where('organization_id', $user->organization_id)
            ->orderByDesc('occurred_at')
            ->limit(10)
            ->get()
            ->map(fn ($e) => (array) $e)
            ->all();

        if (empty($events)) {
            return response()->json(['error' => 'No evidence events available for analysis'], 422);
        }

        $analystUrl = env('AI_NGFW_ANALYST_URL');
        $result = null;

        if ($analystUrl) {
            try {
                $resp = Http::timeout(10)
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

