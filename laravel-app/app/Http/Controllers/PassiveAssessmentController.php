<?php

namespace App\Http\Controllers;

use App\Models\Target;
use App\Services\PassiveHttpAssessmentService;
use Illuminate\Http\RedirectResponse;
use RuntimeException;

class PassiveAssessmentController extends Controller
{
    public function store(Target $target, PassiveHttpAssessmentService $assessment): RedirectResponse
    {
        try {
            $count = $assessment->assess($target);
        } catch (RuntimeException $exception) {
            return back()->withErrors(['assessment' => $exception->getMessage()]);
        }

        $message = $count === 0
            ? 'Passive HTTPS check completed with no missing baseline headers observed. This does not establish that the site is secure.'
            : "Passive HTTPS check completed. {$count} candidate observation(s) added or updated for human review.";

        return back()->with('success', $message);
    }
}
