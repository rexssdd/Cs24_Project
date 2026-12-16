<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;

class AssessmentSession extends Model
{
    public const CONNECTION_CHECK_NAME = 'Website connection check';

    public const PORT_CHECK_NAME = 'Approved TCP port check';

    public const ZAP_BASELINE_NAME = 'OWASP ZAP Baseline passive crawl';

    protected $fillable = ['target_id', 'name', 'methodology', 'status', 'category', 'evidence', 'scan_result'];

    protected function casts(): array
    {
        return ['scan_result' => 'array'];
    }

    /** @return list<int> */
    public function alertIds(): array
    {
        return $this->scan_result['finding_ids'] ?? [];
    }

    public function target()
    {
        return $this->belongsTo(Target::class);
    }
}
