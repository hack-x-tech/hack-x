<?php

use App\Http\Controllers\ActiveAssessmentController;
use App\Http\Controllers\AssessmentController;
use App\Http\Controllers\AuthController;
use App\Http\Controllers\VerificationController;
use Illuminate\Support\Facades\Route;

// Lightweight browser-safe health check; CORS is applied to all api/* routes.
Route::get('/health', function () {
    return response()->json([
        'service' => 'HACK-X API',
        'status' => 'ok',
    ]);
});

Route::prefix('auth')->group(function () {
    Route::post('/register', [AuthController::class, 'register'])->middleware('throttle:3,1');
    Route::post('/login', [AuthController::class, 'login'])->middleware('throttle:5,1');
    Route::middleware('auth:sanctum')->group(function () {
        Route::get('/me', [AuthController::class, 'me']);
        Route::post('/logout', [AuthController::class, 'logout']);
    });
});

Route::prefix('verification')->middleware(['auth:sanctum', 'throttle:5,1'])->group(function () {
    Route::post('/start', [VerificationController::class, 'start']);
    Route::post('/check', [VerificationController::class, 'check']);
});

Route::prefix('assess')->middleware('auth:sanctum')->group(function () {
    Route::post('/tls-hygiene', [AssessmentController::class, 'tlsHygiene'])->middleware('throttle:5,1');
    Route::post('/active-web-baseline', [ActiveAssessmentController::class, 'webBaseline'])->middleware('throttle:2,1');
});
