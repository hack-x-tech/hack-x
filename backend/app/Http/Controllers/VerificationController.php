<?php

namespace App\Http\Controllers;

use App\Models\VerifiedDomain;
use App\Services\DomainVerificationService;
use Illuminate\Http\Request;
use Illuminate\Support\Carbon;
use Illuminate\Validation\ValidationException;

class VerificationController extends Controller
{
    public function __construct(private DomainVerificationService $verifier)
    {
    }

    private function ensureEligibleAccount(Request $request)
    {
        $user = $request->user();
        if (!$user || $user->account_type !== 'individual' || $user->access_status !== 'active') {
            return response()->json(['message' => 'An active individual account is required to verify assessment targets.'], 403);
        }
        return null;
    }

    public function start(Request $request)
    {
        if ($denied = $this->ensureEligibleAccount($request)) return $denied;

        $data = $request->validate([
            'domain' => ['required', 'string', 'max:253', 'regex:/^(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.[A-Za-z0-9-]{1,63})+\.?$/'],
        ]);
        $domain = strtolower(rtrim($data['domain'], '.'));
        $user = $request->user();

        $record = VerifiedDomain::where('domain', $domain)->first();
        if ($record && $record->user_id !== null && (int) $record->user_id !== (int) $user->id) {
            return response()->json(['message' => 'This domain is already registered to another HACK-X account.'], 409);
        }

        $mustReverify = !$record || $record->user_id === null;

        if (!$record) {
            $record = new VerifiedDomain(['domain' => $domain]);
            $record->user_id = $user->id;
        } elseif ($record->user_id === null) {
            // Legacy domain records were not tied to an account. Never transfer
            // their verified state to a new owner; require a fresh DNS proof.
            $record->user_id = $user->id;
        }

        if ($mustReverify || !$record->exists || $record->tokenExpired() || !$record->isVerified()) {
            $record->token = $this->verifier->generateToken();
            $record->verified_at = null;
            $record->token_expires_at = Carbon::now()->addMinutes((int) config('hackx.verification_ttl_minutes'));
            $record->save();
        }

        return response()->json([
            'domain' => $domain,
            'verified' => $record->isVerified(),
            'record_name' => $this->verifier->recordNameFor($domain),
            'record_type' => 'TXT',
            'record_value' => 'hackx-verify=' . $record->token,
            'token_expires_at' => $record->token_expires_at->toIso8601String(),
            'instructions' => 'Add the TXT record, then call /api/verification/check for this domain.',
        ]);
    }

    public function check(Request $request)
    {
        if ($denied = $this->ensureEligibleAccount($request)) return $denied;

        $data = $request->validate(['domain' => ['required', 'string', 'max:253']]);
        $domain = strtolower(rtrim($data['domain'], '.'));
        $record = VerifiedDomain::where('domain', $domain)
            ->where('user_id', $request->user()->id)
            ->first();

        if (!$record) {
            throw ValidationException::withMessages(['domain' => 'Start verification for this domain first.']);
        }
        if ($record->tokenExpired() && !$record->isVerified()) {
            throw ValidationException::withMessages(['domain' => 'Verification token expired. Start again to get a new one.']);
        }

        $ok = $this->verifier->verify($domain, $record->token);
        if ($ok && !$record->isVerified()) {
            $record->verified_at = Carbon::now();
            $record->save();
        }

        return response()->json([
            'domain' => $domain,
            'verified' => $record->isVerified(),
            'matched_this_check' => $ok,
        ]);
    }
}
