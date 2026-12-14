<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;

class Finding extends Model
{
    public const CATEGORIES = [
        'Security Configuration', 'Authentication', 'Input Validation', 'Exposed Files',
        'Access Control', 'Session Management', 'Information Disclosure', 'Business Logic',
    ];

    public const SEVERITIES = ['Critical', 'High', 'Medium', 'Low', 'Informational'];

    protected $fillable = [
        'target_id', 'title', 'affected_component', 'category', 'severity',
        'status', 'evidence', 'ai_interpretation', 'reproduction_notes',
        'remediation', 'justification', 'assessor_name', 'verified_at',
        'affected_url', 'source',
    ];

    protected function casts(): array
    {
        return ['verified_at' => 'datetime', 'ai_advisory' => 'array'];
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
