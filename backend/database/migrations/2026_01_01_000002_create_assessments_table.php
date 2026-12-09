<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('assessments', function (Blueprint $table) {
            $table->id();
            $table->foreignId('verified_domain_id')->constrained()->cascadeOnDelete();
            $table->string('module'); // e.g. "tls_header_hygiene"
            $table->string('status'); // pass | warn | fail | error
            $table->json('result');
            $table->timestamps();

            $table->index(['verified_domain_id', 'module', 'created_at']);
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('assessments');
    }
};
