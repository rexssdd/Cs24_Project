<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;

class Finding extends Model
{
    protected $fillable = [
        'target_id', 'title', 'affected_component', 'category', 'severity',
        'status', 'evidence', 'ai_interpretation', 'reproduction_notes',
        'remediation', 'justification', 'source',
    ];

    public function target()
    {
        return $this->belongsTo(Target::class);
    }
}
