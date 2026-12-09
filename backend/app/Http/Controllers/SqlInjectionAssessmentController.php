<?php

namespace App\\Http\\Controllers;

use App\\Services\\SafeSqlInjectionProbe;
use Illuminate\\Http\\Request;
use Illuminate\\Support\\Facades\\Log;
use Throwable;

class SqlInjectionAssessmentController extends Controller
{
    public function __construct(private SafeSqlInjectionProbe $probe)
    {
    }

    public function scan(Request $request)
    {
        $data = $request->validate([
            'url' => ['required', 'string', 'max:2048', 'url'],
            'authorization_confirmed' => ['required', 'accepted'],
        ]);

        try {
            $result = $this->probe->assess($data['url']);
            return response()->json([
                'module' => 'safe_sql_injection_probe',
                'status' => $result['summary']['status'],
                'result' => $result,
                'created_at' => now()->toIso8601String(),
            ]);
        } catch (Throwable $e) {
            Log::warning('HACK-X safe SQL injection probe failed', [
                'host' => parse_url($data['url'], PHP_URL_HOST),
                'exception' => $e::class,
                'message' => $e->getMessage(),
            ]);

            return response()->json([
                'module' => 'safe_sql_injection_probe',
                'status' => 'error',
                'message' => 'The bounded SQL-injection check could not be completed. Confirm the URL is reachable over HTTPS and contains query parameters.',
            ], 422);
        }
    }
}
