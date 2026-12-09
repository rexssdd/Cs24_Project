<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;

class Target extends Model
{
    protected $fillable = [
        'name', 'url', 'host', 'permitted_ports', 'authorization_ref',
        'module_boundaries', 'active',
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
