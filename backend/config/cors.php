<?php

// Only the frontend origins listed in .env (FRONTEND_ORIGINS) may call this
// API from a browser. Everything else is same-origin server-to-server use.
return [
    'paths' => ['api/*'],
    'allowed_methods' => ['*'],
    'allowed_origins' => config('hackx.frontend_origins', ['http://localhost:5173']),
    'allowed_origins_patterns' => [],
    'allowed_headers' => ['*'],
    'exposed_headers' => [],
    'max_age' => 0,
    'supports_credentials' => false,
];
