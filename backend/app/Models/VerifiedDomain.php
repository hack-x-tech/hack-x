<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Factories\HasFactory;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\HasMany;

/**
 * A domain the caller has proven control over via DNS TXT record. Every
 * assessment module must require verified_at to be non-null before it will
 * touch this domain — see EnsureDomainIsVerified middleware.
 */
class VerifiedDomain extends Model
{
    use HasFactory;

    protected $fillable = ['domain', 'token', 'verified_at', 'token_expires_at'];

    protected $casts = [
        'verified_at' => 'datetime',
        'token_expires_at' => 'datetime',
    ];

    protected $hidden = ['token'];

    public function isVerified(): bool
    {
        return $this->verified_at !== null;
    }

    public function tokenExpired(): bool
    {
        return $this->token_expires_at->isPast();
    }

    public function assessments(): HasMany
    {
        return $this->hasMany(Assessment::class);
    }
}
