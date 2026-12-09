<?php

use App\Http\Controllers\AssessmentController;
use App\Http\Controllers\PublicWebAssessmentController;
use App\Http\Controllers\SqlInjectionAssessmentController;
use Illuminate\Support\Facades\Route;

Route::get('/health', function () {
    return response()->json(['service' => 'HACK-X API', 'status' => 'ok']);
});

Route::post('/assess/tls-hygiene', [AssessmentController::class, 'tlsHygiene'])
    ->middleware('throttle:3,1');

Route::post('/assess/web-baseline', [PublicWebAssessmentController::class, 'scan'])
    ->middleware('throttle:2,1');

Route::post('/assess/sql-injection-safe', [SqlInjectionAssessmentController::class, 'scan'])
    ->middleware('throttle:2,1');
