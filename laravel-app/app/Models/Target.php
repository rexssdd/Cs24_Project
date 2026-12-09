<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;

class Target extends Model
{
    protected $fillable = [
        'name', 'url', 'host', 'permitted_ports', 'authorization_ref',
        'owner_approval_ref', 'module_boundaries', 'scope_exclusions',
        'assessment_notes', 'active',
    ];

    public function findings()
    {
        return $this->hasMany(Finding::class);
    }

    public function sessions()
    {
        return $this->hasMany(AssessmentSession::class);
    }
}
