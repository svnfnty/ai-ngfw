<?php

namespace App\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Symfony\Component\HttpFoundation\Response;

class AuthenticateGatewayToken
{
    public function handle(Request $request, Closure $next): Response
    {
        $token = $request->header('X-Gateway-Token') ?: $request->bearerToken();
        if (! $token) {
            return response()->json(['error' => 'Missing gateway token'], 401);
        }

        $hash = hash('sha256', $token);
        $node = DB::table('firewall_nodes')->where('token_hash', $hash)->first();
        if (! $node) {
            return response()->json(['error' => 'Invalid or revoked gateway credential'], 401);
        }

        $request->attributes->set('auth_gateway', $node);
        $request->attributes->set('organization_id', $node->organization_id);

        return $next($request);
    }
}

