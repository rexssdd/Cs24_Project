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
        $redirect = redirect()->to(route('targets.index').'#target-'.$target->id)
            ->with('scan_target_id', $target->id);

        try {
            $count = $assessment->assess($target);
        } catch (RuntimeException $exception) {
            return $redirect->withErrors(['assessment' => $exception->getMessage()]);
        }

        $message = $count === 0
            ? 'Website scan completed. The sampled response had no baseline header or cookie observations.'
            : "Website scan completed with {$count} candidate observations. Review the target’s findings for details.";

        return $redirect->with('success', $message);
    }
}
