<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;

class VerificationHistory extends Model
{
    protected $fillable = [
        'finding_id', 'previous_status', 'status', 'previous_severity',
        'severity', 'justification', 'assessor_name',
    ];

    public function finding()
    {
        return $this->belongsTo(Finding::class);
    }
}
