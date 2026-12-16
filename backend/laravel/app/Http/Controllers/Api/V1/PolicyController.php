<?php

namespace App\Http\Controllers\Api\V1;

use App\Http\Controllers\Controller;
use App\Support\AuditRecorder;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;

class PolicyController extends Controller
{
    public function index(Request $request): JsonResponse
    {
        $orgId = $request->attributes->get('organization_id');
        $page = max(1, (int) $request->query('page', 1));
        $perPage = max(1, min(100, (int) $request->query('per_page', 25)));
        $base = DB::table('firewall_policies')->where('organization_id', $orgId);
        $total = (clone $base)->count();
        $totalPages = max(1, (int) ceil($total / $perPage));
        $page = min($page, $totalPages);

        $policies = (clone $base)
            ->orderByDesc('id')
            ->forPage($page, $perPage)
            ->get()
            ->map(function ($pol) {
                $pol->rules = json_decode($pol->rules, true);
                return $pol;
            });

        return response()->json([
            'policies' => $policies,
            'pagination' => [
                'page' => $page,
                'per_page' => $perPage,
                'total' => $total,
                'total_pages' => $totalPages,
            ],
            'stats' => [
                'total' => $total,
                'pending_total' => (clone $base)->whereIn('status', ['draft', 'pending_approval', 'approved'])->count(),
            ],
        ]);
    }

    public function store(Request $request): JsonResponse
    {
        $user = $request->attributes->get('auth_user');
        $validated = $request->validate([
            'policy_id' => ['required', 'string', 'regex:/^[A-Za-z0-9._-]{1,64}$/'],
            'version' => ['required', 'string', 'regex:/^[A-Za-z0-9._-]{1,32}$/'],
            'description' => ['nullable', 'string', 'max:240'],
            'rules' => ['required', 'array', 'min:1'],
            'rules.*.rule_id' => ['required', 'string', 'max:64'],
            'rules.*.action' => ['required', 'string', 'in:accept,drop,reject'],
            'rules.*.protocol' => ['required', 'string', 'in:tcp,udp,icmp'],
            'rules.*.src_cidr' => ['required', 'string', 'max:64'],
            'rules.*.dst_cidr' => ['required', 'string', 'max:64'],
            'rules.*.dst_port' => ['nullable', 'integer', 'between:1,65535'],
            'rules.*.rate_limit' => ['nullable', 'string', 'max:32'],
        ]);

        // Prevent ICMP + dst_port invalid combinations
        foreach ($validated['rules'] as $rule) {
            if ($rule['protocol'] === 'icmp' && ! empty($rule['dst_port'])) {
                return response()->json(['error' => "Rule {$rule['rule_id']}: dst_port is not valid for icmp"], 422);
            }
        }

        $now = now();
        $id = DB::table('firewall_policies')->insertGetId([
            'organization_id' => $user->organization_id,
            'policy_id' => $validated['policy_id'],
            'version' => $validated['version'],
            'status' => 'pending_approval',
            'description' => $validated['description'] ?? null,
            'rules' => json_encode($validated['rules']),
            'created_by' => $user->id,
            'created_at' => $now,
            'updated_at' => $now,
        ]);

        AuditRecorder::record(
            $user->organization_id,
            'human',
            (string) $user->id,
            'policy_created',
            'firewall_policy',
            (string) $id,
            ['policy_id' => $validated['policy_id'], 'version' => $validated['version']]
        );

        return response()->json(['policy' => $this->loadPolicy($id)], 201);
    }

    public function approve(Request $request, int $id): JsonResponse
    {
        $user = $request->attributes->get('auth_user');
        $pol = DB::table('firewall_policies')->where('id', $id)->where('organization_id', $user->organization_id)->first();
        if (! $pol) {
            return response()->json(['error' => 'Policy not found'], 404);
        }
        if (! in_array($pol->status, ['draft', 'pending_approval'], true)) {
            return response()->json(['error' => "Cannot approve policy in status {$pol->status}"], 422);
        }

        $canonical = json_encode(['policy_id' => $pol->policy_id, 'version' => $pol->version, 'rules' => json_decode($pol->rules, true)]);
        $digest = hash('sha256', (string) $canonical);

        DB::table('firewall_policies')->where('id', $id)->update([
            'status' => 'approved',
            'approved_by' => $user->id,
            'approved_at' => now(),
            'signature_sha256' => $digest,
            'updated_at' => now(),
        ]);

        AuditRecorder::record(
            $user->organization_id,
            'human',
            (string) $user->id,
            'policy_approved',
            'firewall_policy',
            (string) $id,
            ['sha256' => $digest, 'version' => $pol->version]
        );

        return response()->json(['policy' => $this->loadPolicy($id)]);
    }

    public function deploy(Request $request, int $id): JsonResponse
    {
        $user = $request->attributes->get('auth_user');
        $pol = DB::table('firewall_policies')->where('id', $id)->where('organization_id', $user->organization_id)->first();
        if (! $pol) {
            return response()->json(['error' => 'Policy not found'], 404);
        }
        if ($pol->status !== 'approved') {
            return response()->json(['error' => 'Policy must be approved before deployment'], 422);
        }

        $previousDeployed = DB::table('firewall_policies')
            ->where('organization_id', $user->organization_id)
            ->where('status', 'deployed')
            ->first();

        DB::table('firewall_policies')->where('id', $id)->update([
            'status' => 'deployed',
            'previous_policy_id' => $previousDeployed?->id,
            'deployed_at' => now(),
            'updated_at' => now(),
        ]);

        if ($previousDeployed) {
            DB::table('firewall_policies')->where('id', $previousDeployed->id)->update([
                'status' => 'superseded',
                'updated_at' => now(),
            ]);
        }

        DB::table('firewall_nodes')
            ->where('organization_id', $user->organization_id)
            ->update(['enforced_policy_version' => $pol->version, 'updated_at' => now()]);

        AuditRecorder::record(
            $user->organization_id,
            'human',
            (string) $user->id,
            'policy_deployed',
            'firewall_policy',
            (string) $id,
            ['version' => $pol->version, 'previous_policy_id' => $previousDeployed?->id]
        );

        return response()->json(['policy' => $this->loadPolicy($id)]);
    }

    public function rollback(Request $request, int $id): JsonResponse
    {
        $user = $request->attributes->get('auth_user');
        $pol = DB::table('firewall_policies')->where('id', $id)->where('organization_id', $user->organization_id)->first();
        if (! $pol) {
            return response()->json(['error' => 'Policy not found'], 404);
        }

        $targetId = $pol->previous_policy_id;
        $target = $targetId
            ? DB::table('firewall_policies')->where('id', $targetId)->where('organization_id', $user->organization_id)->first()
            : DB::table('firewall_policies')->where('organization_id', $user->organization_id)->where('id', '<>', $id)->orderBy('id')->first();

        if (! $target) {
            return response()->json(['error' => 'No previous known-good policy available for rollback'], 422);
        }

        DB::table('firewall_policies')->where('id', $id)->update(['status' => 'rolled_back', 'updated_at' => now()]);
        DB::table('firewall_policies')->where('id', $target->id)->update(['status' => 'deployed', 'deployed_at' => now(), 'updated_at' => now()]);

        DB::table('firewall_nodes')
            ->where('organization_id', $user->organization_id)
            ->update(['enforced_policy_version' => $target->version, 'updated_at' => now()]);

        AuditRecorder::record(
            $user->organization_id,
            'human',
            (string) $user->id,
            'policy_rolled_back',
            'firewall_policy',
            (string) $id,
            ['restored_policy_id' => $target->id, 'restored_version' => $target->version]
        );

        return response()->json([
            'rolled_back_from' => $this->loadPolicy($id),
            'restored_active' => $this->loadPolicy($target->id),
        ]);
    }

    public function latestForGateway(Request $request): JsonResponse
    {
        $gateway = $request->attributes->get('auth_gateway');
        $pol = DB::table('firewall_policies')
            ->where('organization_id', $gateway->organization_id)
            ->where('status', 'deployed')
            ->orderByDesc('deployed_at')
            ->orderByDesc('id')
            ->first();

        if (! $pol) {
            return response()->json(['error' => 'No deployed policy found'], 404);
        }

        $policyDoc = [
            'policy_id' => $pol->policy_id,
            'version' => $pol->version,
            'default_forward_policy' => 'drop',
            'description' => $pol->description ?? '',
            'rules' => json_decode($pol->rules, true),
        ];

        $sorted = $this->recursiveKeySort($policyDoc);
        $canonical = json_encode($sorted, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
        $digest = hash('sha256', $canonical);
        $hmacKey = env('AI_NGFW_POLICY_HMAC_KEY', 'dev-lab-policy-signing-key');
        $signature = hash_hmac('sha256', $digest, $hmacKey);

        return response()->json([
            'policy' => $policyDoc,
            'integrity' => [
                'alg' => 'hmac-sha256',
                'signer' => 'control-plane',
                'sha256' => $digest,
                'signature' => $signature,
            ],
        ]);
    }

    private function recursiveKeySort(mixed $value): mixed
    {
        if (! is_array($value)) {
            return $value;
        }
        $isAssoc = array_keys($value) !== range(0, count($value) - 1);
        if ($isAssoc) {
            ksort($value);
        }
        foreach ($value as $k => $v) {
            $value[$k] = $this->recursiveKeySort($v);
        }
        return $value;
    }

    private function loadPolicy(int $id): object
    {
        $pol = DB::table('firewall_policies')->where('id', $id)->first();
        if ($pol) {
            $pol->rules = json_decode($pol->rules, true);
        }
        return $pol;
    }
}

