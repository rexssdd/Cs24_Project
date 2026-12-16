<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;

class AssessmentSession extends Model
{
    public const CONNECTION_CHECK_NAME = 'Website connection check';

    protected $fillable = ['target_id', 'name', 'methodology', 'status', 'category', 'evidence', 'scan_result'];

    protected function casts(): array
    {
        return ['scan_result' => 'array'];
    }

    public function target()
    {
        return $this->belongsTo(Target::class);
    }
}
