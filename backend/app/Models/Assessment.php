<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Factories\HasFactory;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;

class Assessment extends Model
{
    use HasFactory;

    protected $fillable = ['verified_domain_id', 'module', 'status', 'result'];

    protected $casts = [
        'result' => 'array',
    ];

    public function domain(): BelongsTo
    {
        return $this->belongsTo(VerifiedDomain::class, 'verified_domain_id');
    }
}
