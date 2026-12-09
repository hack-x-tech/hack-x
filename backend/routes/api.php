<?php

use App\\Http\\Controllers\\AssessmentController;
use Illuminate\\Support\\Facades\\Route;

Route::get('/health', function () {
    return response()->json(['service' => 'HACK-X API', 'status' => 'ok']);
});

Route::post('/assess/tls-hygiene', [AssessmentController::class, 'tlsHygiene'])
    ->middleware('throttle:3,1');
