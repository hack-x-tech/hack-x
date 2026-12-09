<?php

namespace App\Http\Controllers;

use App\Models\User;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Hash;
use Illuminate\Validation\ValidationException;

class AuthController extends Controller
{
    public function register(Request $request)
    {
        $request->merge(['email' => strtolower(trim((string) $request->input('email', '')))]);
        $data = $request->validate([
            'name' => ['required', 'string', 'max:120'],
            'email' => ['required', 'string', 'email:rfc', 'max:255', 'unique:users,email'],
            'password' => ['required', 'string', 'min:12', 'confirmed'],
            'account_type' => ['required', 'in:individual,government,organization'],
        ]);

        if ($data['account_type'] === 'organization') {
            return response()->json([
                'message' => 'Organization registration is currently restricted. Please check back later.',
                'code' => 'organization_registration_closed',
            ], 403);
        }

        $government = $data['account_type'] === 'government';
        $user = User::create([
            'name' => $data['name'],
            'email' => strtolower($data['email']),
            'password' => $data['password'],
            'account_type' => $data['account_type'],
            'access_status' => $government ? 'verification_pending' : 'active',
        ]);

        $token = $user->createToken('hackx-browser', ['*'], now()->addDays(7))->plainTextToken;

        return response()->json([
            'message' => $government
                ? 'Your government account application has been received. Identity verification and manual approval are required before government access is enabled.'
                : 'Your free individual account is ready.',
            'token' => $token,
            'user' => $this->userPayload($user),
        ], 201);
    }

    public function login(Request $request)
    {
        $data = $request->validate([
            'email' => ['required', 'email:rfc'],
            'password' => ['required', 'string'],
        ]);

        $user = User::where('email', strtolower($data['email']))->first();

        if (!$user || !Hash::check($data['password'], $user->password)) {
            throw ValidationException::withMessages([
                'email' => ['The supplied credentials are incorrect.'],
            ]);
        }

        $token = $user->createToken('hackx-browser')->plainTextToken;

        return response()->json([
            'message' => 'Welcome back.',
            'token' => $token,
            'user' => $this->userPayload($user),
        ]);
    }

    public function me(Request $request)
    {
        return response()->json(['user' => $this->userPayload($request->user())]);
    }

    public function logout(Request $request)
    {
        $request->user()->currentAccessToken()?->delete();

        return response()->json(['message' => 'You have been signed out.']);
    }

    private function userPayload(User $user): array
    {
        return [
            'id' => $user->id,
            'name' => $user->name,
            'email' => $user->email,
            'account_type' => $user->account_type,
            'access_status' => $user->access_status,
            'email_verified' => $user->hasVerifiedEmail(),
        ];
    }
}
