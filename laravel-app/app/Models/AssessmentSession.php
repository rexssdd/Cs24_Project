<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;

class AssessmentSession extends Model
{
    protected $fillable = ['target_id', 'name', 'methodology', 'status', 'category', 'evidence'];

    public function target()
    {
        return $this->belongsTo(Target::class);
    }
}
