<?php

use Illuminate\Support\Facades\Route;

Route::get('/', function () {
    return response()->json(['service' => 'HACK-X backend', 'status' => 'ok']);
});
