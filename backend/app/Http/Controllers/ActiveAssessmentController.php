<?php

namespace App\Http\Controllers;

use App\Models\Assessment;
use App\Models\VerifiedDomain;
use App\Services\ActiveWebAssessmentService;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Log;
use Throwable;

class ActiveAssessmentController extends Controller
{
    public function __construct(private ActiveWebAssessmentService $scanner)
    {
    }

    public function webBaseline(Request $request)
    {
        $user = $request->user();
        if (!$user || $user->account_type !== 'individual' || $user->access_status !== 'active') {
            return response()->json(['message' => 'An active individual account is required to run active assessments.'], 403);
        }

        $data = $request->validate([
            'domain' => ['required', 'string', 'max:253', 'regex:/^(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.[A-Za-z0-9-]{1,63})+\.?$/'],
            'authorization_confirmed' => ['required', 'accepted'],
            'profile' => ['required', 'in:safe_active_web_baseline'],
        ]);

        $domain = strtolower(rtrim($data['domain'], '.'));
        $verified = VerifiedDomain::query()
            ->where('domain', $domain)
            ->where('user_id', $user->id)
            ->whereNotNull('verified_at')
            ->first();

        if (!$verified) {
            return response()->json([
                'message' => 'Verify this domain under your own account before running active tests.',
                'code' => 'DOMAIN_NOT_VERIFIED',
            ], 403);
        }

        try {
            $result = $this->scanner->assess($domain);
            $assessment = Assessment::create([
                'verified_domain_id' => $verified->id,
                'module' => 'active_web_baseline',
                'status' => $result['summary']['status'],
                'result' => $result,
            ]);

            return response()->json([
                'id' => $assessment->id,
                'domain' => $domain,
                'module' => 'active_web_baseline',
                'status' => $assessment->status,
                'result' => $result,
                'created_at' => $assessment->created_at?->toIso8601String(),
            ]);
        } catch (Throwable $e) {
            Log::warning('HACK-X active web baseline failed', [
                'domain' => $domain,
                'user_id' => $user->id,
                'exception' => $e::class,
                'message' => $e->getMessage(),
            ]);

            return response()->json([
                'message' => 'The active assessment could not be completed. Check that the verified domain is reachable over HTTPS.',
            ], 422);
        }
    }
}
