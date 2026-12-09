<?php

namespace App\Http\Controllers;

use App\Services\TlsHygieneService;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Log;
use Throwable;

class AssessmentController extends Controller
{
    public function __construct(private TlsHygieneService $tls)
    {
    }

    /**
     * Run passive TLS and security-header checks directly.
     * This endpoint does not perform exploitation, port scanning, or writes
     * to the target. SsrfGuard still blocks private and reserved addresses.
     */
    public function tlsHygiene(Request $request)
    {
        $user = $request->user();
        if (!$user || $user->account_type !== 'individual' || $user->access_status !== 'active') {
            return response()->json(['message' => 'An active individual account is required to run this assessment.'], 403);
        }

        $data = $request->validate([
            'domain' => [
                'required',
                'string',
                'max:253',
                'regex:/^(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.[A-Za-z0-9-]{1,63})+\.?$/',
            ],
        ]);

        $domain = strtolower(rtrim($data['domain'], '.'));

        try {
            $result = $this->tls->assess($domain);
            $status = $this->overallStatus($result);
        } catch (Throwable $e) {
            Log::warning('HACK-X passive assessment failed', [
                'domain' => $domain,
                'exception' => $e::class,
                'message' => $e->getMessage(),
            ]);

            return response()->json([
                'domain' => $domain,
                'module' => 'tls_header_hygiene',
                'status' => 'error',
                'result' => ['error' => 'The passive assessment could not be completed for this domain.'],
            ], 422);
        }

        return response()->json([
            'id' => null,
            'domain' => $domain,
            'module' => 'tls_header_hygiene',
            'status' => $status,
            'result' => $result,
            'created_at' => now()->toIso8601String(),
        ]);
    }

    private function overallStatus(array $result): string
    {
        $headerScore = $result['headers']['score'] ?? 0;
        $statuses = [
            $result['certificate']['status'] ?? 'error',
            $result['redirect']['status'] ?? 'error',
            $headerScore >= 80 ? 'pass' : ($headerScore >= 50 ? 'warn' : 'fail'),
        ];

        if (in_array('error', $statuses, true)) return 'error';
        if (in_array('fail', $statuses, true)) return 'fail';
        if (in_array('warn', $statuses, true)) return 'warn';
        return 'pass';
    }
}
