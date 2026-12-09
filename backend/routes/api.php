<?php

use App\Http\Controllers\AssessmentController;
use App\Http\Controllers\VerificationController;
use Illuminate\Support\Facades\Route;

// Lightweight browser-safe health check; CORS is applied to all api/* routes.
Route::get('/health', function () {
    return response()->json([
        'service' => 'HACK-X API',
        'status' => 'ok',
    ]);
});

Route::prefix('verification')->group(function () {
    Route::post('/start', [VerificationController::class, 'start']);
    Route::post('/check', [VerificationController::class, 'check']);
});

Route::prefix('assess')->group(function () {
    Route::post('/tls-hygiene', [AssessmentController::class, 'tlsHygiene']);
    Route::get('/history', [AssessmentController::class, 'history']);
});
