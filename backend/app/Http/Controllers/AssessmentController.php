<?php

namespace App\Http\Controllers;

use App\Models\Assessment;
use App\Models\VerifiedDomain;
use App\Services\TlsHygieneService;
use Illuminate\Http\Request;
use Illuminate\Validation\ValidationException;
use Throwable;

/**
 * Runs assessment modules against a domain. Every method here looks the
 * domain up as a VerifiedDomain and checks isVerified() before doing any
 * network I/O — this is the enforcement point, not just the route list,
 * so a future module added here inherits the same gate by construction.
 */
class AssessmentController extends Controller
{
    public function __construct(private TlsHygieneService $tls)
    {
    }

    public function tlsHygiene(Request $request)
    {
        $data = $request->validate(['domain' => ['required', 'string', 'max:255']]);
        $domain = $this->requireVerifiedDomain($data['domain']);

        try {
            $result = $this->tls->assess($domain->domain);
            $status = $this->overallStatus($result);
        } catch (Throwable $e) {
            $result = ['error' => $e->getMessage()];
            $status = 'error';
        }

        $assessment = $domain->assessments()->create([
            'module' => 'tls_header_hygiene',
            'status' => $status,
            'result' => $result,
        ]);

        return response()->json([
            'id' => $assessment->id,
            'domain' => $domain->domain,
            'module' => 'tls_header_hygiene',
            'status' => $status,
            'result' => $result,
            'created_at' => $assessment->created_at->toIso8601String(),
        ]);
    }

    public function history(Request $request)
    {
        $data = $request->validate(['domain' => ['required', 'string', 'max:255']]);
        $domain = $this->requireVerifiedDomain($data['domain']);

        return response()->json(
            $domain->assessments()->latest()->limit(50)->get(['id', 'module', 'status', 'result', 'created_at'])
        );
    }

    private function requireVerifiedDomain(string $domain): VerifiedDomain
    {
        $domain = strtolower($domain);
        $record = VerifiedDomain::where('domain', $domain)->first();

        if (!$record || !$record->isVerified()) {
            throw ValidationException::withMessages([
                'domain' => 'This domain has not completed ownership verification yet. Use /api/verification/start and /api/verification/check first.',
            ]);
        }
        return $record;
    }

    private function overallStatus(array $result): string
    {
        $statuses = [
            $result['certificate']['status'] ?? 'error',
            $result['redirect']['status'] ?? 'error',
            $result['headers']['score'] >= 80 ? 'pass' : ($result['headers']['score'] >= 50 ? 'warn' : 'fail'),
        ];
        if (in_array('error', $statuses, true)) return 'error';
        if (in_array('fail', $statuses, true)) return 'fail';
        if (in_array('warn', $statuses, true)) return 'warn';
        return 'pass';
    }
}
