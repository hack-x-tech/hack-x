<?php

return [
    // How long an issued-but-unverified domain token stays valid before
    // the caller must request a new one. Keeps stale tokens from sitting
    // around indefinitely.
    'verification_ttl_minutes' => (int) env('HACKX_VERIFICATION_TTL_MINUTES', 60),

    // Origins the API will answer CORS preflight for (your frontend's dev
    // and production URLs). Edit this via FRONTEND_ORIGINS in .env.
    'frontend_origins' => array_filter(explode(' ', (string) env('FRONTEND_ORIGINS', 'http://localhost:5173'))),
];
