<?php

namespace App\Http\Controllers;

use App\Models\VerifiedDomain;
use App\Services\DomainVerificationService;
use Illuminate\Http\Request;
use Illuminate\Support\Carbon;
use Illuminate\Validation\ValidationException;

/**
 * Step one for every domain in the platform: prove you control it before
 * anything else will run against it. No assessment route in this app
 * accepts a bare domain string — they all require a VerifiedDomain whose
 * verified_at is set.
 */
class VerificationController extends Controller
{
    public function __construct(private DomainVerificationService $verifier)
    {
    }

    /**
     * Issue (or re-issue, if expired) a verification token for a domain
     * and tell the caller exactly what DNS record to publish.
     */
    public function start(Request $request)
    {
        $data = $request->validate([
            'domain' => ['required', 'string', 'max:255', 'regex:/^(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.[A-Za-z0-9-]{1,63})+$/'],
        ]);
        $domain = strtolower($data['domain']);

        $record = VerifiedDomain::firstOrNew(['domain' => $domain]);

        if (!$record->exists || $record->tokenExpired()) {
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
            'record_value' => "hackx-verify={$record->token}",
            'token_expires_at' => $record->token_expires_at->toIso8601String(),
            'instructions' => "Add a TXT record named {$this->verifier->recordNameFor($domain)} ".
                "with the value shown, then call /api/verification/check for this domain.",
        ]);
    }

    /**
     * Look up the TXT record and, if it matches, mark the domain verified.
     */
    public function check(Request $request)
    {
        $data = $request->validate(['domain' => ['required', 'string', 'max:255']]);
        $domain = strtolower($data['domain']);

        $record = VerifiedDomain::where('domain', $domain)->first();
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
