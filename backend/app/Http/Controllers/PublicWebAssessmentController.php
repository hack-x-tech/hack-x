<?php

namespace App\Http\Controllers;

use App\Services\ActiveWebAssessmentService;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Log;
use Throwable;

class PublicWebAssessmentController extends Controller
{
    public function __construct(private ActiveWebAssessmentService $scanner)
    {
    }

    public function scan(Request $request)
    {
        $data = $request->validate([
            'domain' => ['required', 'string', 'max:253', 'regex:/^(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.[A-Za-z0-9-]{1,63})+\.?$/'],
            'authorization_confirmed' => ['required', 'accepted'],
        ]);

        $domain = strtolower(rtrim($data['domain'], '.'));
        try {
            $result = $this->scanner->assess($domain);
            return response()->json([
                'domain' => $domain,
                'module' => 'public_web_baseline',
                'status' => $result['summary']['status'],
                'result' => $result,
                'created_at' => now()->toIso8601String(),
            ]);
        } catch (Throwable $e) {
            Log::warning('HACK-X public web assessment failed', [
                'domain' => $domain,
                'exception' => $e::class,
                'message' => $e->getMessage(),
            ]);
            return response()->json([
                'message' => 'The web assessment could not be completed. Confirm the domain is reachable over HTTPS.',
            ], 422);
        }
    }
}
