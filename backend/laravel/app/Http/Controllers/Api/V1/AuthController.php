<?php

namespace App\Http\Controllers\Api\V1;

use App\Http\Controllers\Controller;
use App\Support\AuditRecorder;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Str;

class AuthController extends Controller
{
    public function login(Request $request): JsonResponse
    {
        $validated = $request->validate([
            'email' => ['required', 'email'],
            'password' => ['required', 'string'],
        ]);

        $user = DB::table('users')->where('email', $validated['email'])->first();
        if (! $user || ! Hash::check($validated['password'], $user->password)) {
            return response()->json(['error' => 'Invalid credentials'], 401);
        }

        $plainToken = 'ngfw_u_' . Str::random(40);
        $expiresAt = now()->addHours(12);

        DB::table('users')->where('id', $user->id)->update([
            'api_token_hash' => hash('sha256', $plainToken),
            'token_expires_at' => $expiresAt,
            'updated_at' => now(),
        ]);

        AuditRecorder::record(
            $user->organization_id,
            'human',
            (string) $user->id,
            'user_login',
            'user',
            (string) $user->id,
            ['email' => $user->email, 'role' => $user->role]
        );

        return response()->json([
            'token' => $plainToken,
            'expires_at' => $expiresAt->toIso8601String(),
            'user' => [
                'id' => $user->id,
                'name' => $user->name,
                'email' => $user->email,
                'role' => $user->role,
                'organization_id' => $user->organization_id,
            ],
        ]);
    }

    public function logout(Request $request): JsonResponse
    {
        $user = $request->attributes->get('auth_user');
        DB::table('users')->where('id', $user->id)->update([
            'api_token_hash' => null,
            'token_expires_at' => null,
            'updated_at' => now(),
        ]);

        AuditRecorder::record($user->organization_id, 'human', (string) $user->id, 'user_logout');

        return response()->json(['status' => 'logged_out']);
    }

    public function me(Request $request): JsonResponse
    {
        $user = $request->attributes->get('auth_user');

        return response()->json([
            'id' => $user->id,
            'name' => $user->name,
            'email' => $user->email,
            'role' => $user->role,
            'organization_id' => $user->organization_id,
        ]);
    }

    public function changePassword(Request $request): JsonResponse
    {
        $user = $request->attributes->get('auth_user');
        $validated = $request->validate([
            'current_password' => ['required', 'string'],
            'new_password' => ['required', 'string', 'min:8', 'max:128'],
        ]);

        if (! Hash::check($validated['current_password'], $user->password)) {
            return response()->json(['error' => 'Current password is incorrect'], 422);
        }

        DB::table('users')->where('id', $user->id)->update([
            'password' => Hash::make($validated['new_password']),
            'api_token_hash' => null,
            'token_expires_at' => null,
            'updated_at' => now(),
        ]);

        AuditRecorder::record(
            $user->organization_id,
            'human',
            (string) $user->id,
            'user_password_changed',
            'user',
            (string) $user->id
        );

        return response()->json(['status' => 'password_updated']);
    }
}

