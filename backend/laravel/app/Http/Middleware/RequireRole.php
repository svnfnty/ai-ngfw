<?php

namespace App\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

class RequireRole
{
    public function handle(Request $request, Closure $next, string ...$roles): Response
    {
        $user = $request->attributes->get('auth_user');
        if (! $user) {
            return response()->json(['error' => 'Human operator authentication required'], 401);
        }

        if (! in_array($user->role, $roles, true)) {
            return response()->json([
                'error' => 'Insufficient role privileges',
                'required_roles' => $roles,
                'actual_role' => $user->role,
            ], 403);
        }

        return $next($request);
    }
}

