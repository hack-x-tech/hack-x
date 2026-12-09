<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('verified_domains', function (Blueprint $table) {
            $table->id();
            $table->string('domain')->unique();
            $table->string('token', 64);
            $table->timestamp('verified_at')->nullable();
            $table->timestamp('token_expires_at');
            $table->timestamps();

            $table->index('verified_at');
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('verified_domains');
    }
};
