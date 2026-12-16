<?php

namespace App\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Symfony\Component\HttpFoundation\Response;

class AuthenticateHumanToken
{
    public function handle(Request $request, Closure $next): Response
    {
        $token = $request->bearerToken();
        if (! $token) {
            return response()->json(['error' => 'Missing bearer token'], 401);
        }

        $hash = hash('sha256', $token);
        $user = DB::table('users')
            ->where('api_token_hash', $hash)
            ->first();

        if (! $user) {
            return response()->json(['error' => 'Invalid or revoked human token'], 401);
        }

        if ($user->token_expires_at && now()->greaterThan($user->token_expires_at)) {
            return response()->json(['error' => 'Token expired'], 401);
        }

        $request->attributes->set('auth_user', $user);
        $request->attributes->set('organization_id', $user->organization_id);

        return $next($request);
    }
}

