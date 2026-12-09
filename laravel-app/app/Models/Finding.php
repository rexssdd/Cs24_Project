<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;

class Finding extends Model
{
    protected $fillable = [
        'target_id', 'title', 'affected_component', 'category', 'severity',
        'status', 'evidence', 'ai_interpretation', 'reproduction_notes',
        'remediation', 'justification', 'assessor_name', 'verified_at',
        'affected_url', 'source',
    ];

    protected function casts(): array
    {
        return ['verified_at' => 'datetime'];
    }

    public function target()
    {
        return $this->belongsTo(Target::class);
    }

    public function verificationHistories()
    {
        return $this->hasMany(VerificationHistory::class)->latest();
    }
}
