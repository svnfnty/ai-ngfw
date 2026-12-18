<?php

namespace App\Http\Controllers\Api\V1;

use App\Http\Controllers\Controller;
use App\Support\AuditRecorder;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;

class NodeController extends Controller
{
    public function index(Request $request): JsonResponse
    {
        $orgId = $request->attributes->get('organization_id');
        $nodes = DB::table('firewall_nodes')
            ->where('organization_id', $orgId)
            ->select(['id', 'organization_id', 'name', 'hostname', 'region', 'status', 'enforced_policy_version', 'last_heartbeat_at', 'metadata', 'created_at'])
            ->orderBy('id')
            ->get()
            ->map(function ($node) {
                $node->metadata = $node->metadata ? json_decode($node->metadata, true) : null;
                return $node;
            });

        return response()->json(['nodes' => $nodes]);
    }

    public function register(Request $request): JsonResponse
    {
        $user = $request->attributes->get('auth_user');
        $validated = $request->validate([
            'name' => ['required', 'string', 'max:64'],
            'hostname' => ['required', 'string', 'max:128'],
            'region' => ['nullable', 'string', 'max:64'],
            'enforced_policy_version' => ['nullable', 'string', 'max:64'],
            'metadata' => ['nullable', 'array'],
        ]);

        $gatewayToken = 'ngfw_gw_' . Str::random(40);
        $now = now();

        $nodeId = DB::table('firewall_nodes')->insertGetId([
            'organization_id' => $user->organization_id,
            'name' => $validated['name'],
            'hostname' => $validated['hostname'],
            'region' => $validated['region'] ?? 'local-lab',
            'status' => 'registered',
            'enforced_policy_version' => $validated['enforced_policy_version'] ?? 'none',
            'token_hash' => hash('sha256', $gatewayToken),
            'last_heartbeat_at' => null,
            'metadata' => json_encode($validated['metadata'] ?? []),
            'created_at' => $now,
            'updated_at' => $now,
        ]);

        AuditRecorder::record(
            $user->organization_id,
            'human',
            (string) $user->id,
            'gateway_registered',
            'firewall_node',
            (string) $nodeId,
            ['name' => $validated['name'], 'hostname' => $validated['hostname']]
        );

        return response()->json([
            'node' => [
                'id' => $nodeId,
                'name' => $validated['name'],
                'hostname' => $validated['hostname'],
                'region' => $validated['region'] ?? 'local-lab',
                'status' => 'registered',
                'enforced_policy_version' => $validated['enforced_policy_version'] ?? 'none',
            ],
            'gateway_token' => $gatewayToken,
        ], 201);
    }

    public function destroy(Request $request, int $id): JsonResponse
    {
        $user = $request->attributes->get('auth_user');
        $orgId = (int) $user->organization_id;

        return DB::transaction(function () use ($id, $orgId, $user) {
            $node = DB::table('firewall_nodes')
                ->where('organization_id', $orgId)
                ->where('id', $id)
                ->lockForUpdate()
                ->first();

            if (! $node) {
                return response()->json(['error' => 'Gateway node not found'], 404);
            }

            $linkedSegments = DB::table('protected_networks')
                ->where('organization_id', $orgId)
                ->where('firewall_node_id', $id)
                ->count();

            // Make the existing nullOnDelete behavior explicit so the response and audit are predictable.
            if ($linkedSegments > 0) {
                DB::table('protected_networks')
                    ->where('organization_id', $orgId)
                    ->where('firewall_node_id', $id)
                    ->update(['firewall_node_id' => null]);
            }

            DB::table('firewall_nodes')
                ->where('organization_id', $orgId)
                ->where('id', $id)
                ->delete();

            AuditRecorder::record(
                $orgId,
                'human',
                (string) $user->id,
                'gateway_deleted',
                'firewall_node',
                (string) $id,
                [
                    'name' => $node->name,
                    'hostname' => $node->hostname,
                    'linked_network_segments_unassigned' => $linkedSegments,
                ]
            );

            return response()->json([
                'status' => 'deleted',
                'node_id' => $id,
                'linked_network_segments_unassigned' => $linkedSegments,
            ]);
        });
    }

    public function health(Request $request, int $id): JsonResponse
    {
        $orgId = $request->attributes->get('organization_id');
        $node = DB::table('firewall_nodes')
            ->where('id', $id)
            ->where('organization_id', $orgId)
            ->select(['id', 'name', 'hostname', 'region', 'status', 'enforced_policy_version', 'last_heartbeat_at', 'metadata'])
            ->first();

        if (! $node) {
            return response()->json(['error' => 'Gateway node not found'], 404);
        }

        $node->metadata = $node->metadata ? json_decode($node->metadata, true) : null;
        return response()->json(['health' => $node]);
    }

    public function heartbeat(Request $request, int $id): JsonResponse
    {
        $gateway = $request->attributes->get('auth_gateway');
        if ((int) $gateway->id !== $id) {
            return response()->json(['error' => 'Gateway credential cannot update another node'], 403);
        }

        $validated = $request->validate([
            'status' => ['nullable', 'string', 'in:online,degraded,isolated'],
            'enforced_policy_version' => ['nullable', 'string', 'max:64'],
        ]);

        DB::table('firewall_nodes')->where('id', $id)->update([
            'status' => $validated['status'] ?? 'online',
            'enforced_policy_version' => $validated['enforced_policy_version'] ?? $gateway->enforced_policy_version,
            'last_heartbeat_at' => now(),
            'updated_at' => now(),
        ]);

        return response()->json(['status' => 'ok', 'node_id' => $id]);
    }
}

