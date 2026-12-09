<?php

use App\Http\Controllers\AssessmentController;
use App\Http\Controllers\VerificationController;
use Illuminate\Support\Facades\Route;

/*
 * Every route a client needs, in the order they're meant to be called:
 *   1. POST /verification/start  — get a token + DNS record to publish
 *   2. POST /verification/check  — confirm the TXT record is live
 *   3. POST /assess/tls-hygiene   — only works once step 2 succeeded
 *   4. GET  /assess/history       — past results for a verified domain
 */

Route::prefix('verification')->group(function () {
    Route::post('/start', [VerificationController::class, 'start']);
    Route::post('/check', [VerificationController::class, 'check']);
});

Route::prefix('assess')->group(function () {
    Route::post('/tls-hygiene', [AssessmentController::class, 'tlsHygiene']);
    Route::get('/history', [AssessmentController::class, 'history']);
});
