<?php

namespace App\Http\Controllers;

use App\Models\Target;
use App\Services\PassiveHttpAssessmentService;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use RuntimeException;

class PassiveAssessmentController extends Controller
{
    public function store(Request $request, Target $target, PassiveHttpAssessmentService $assessment): RedirectResponse
    {
        $validated = $request->validate(['check' => 'sometimes|in:connection,passive']);
        $connectionOnly = ($validated['check'] ?? 'passive') === 'connection';
        $redirect = redirect()->to(route('targets.index').'#target-'.$target->id)
            ->with('scan_target_id', $target->id);

        try {
            $run = $assessment->assess($target, $connectionOnly);
        } catch (RuntimeException $exception) {
            return $redirect->withErrors(['assessment' => $exception->getMessage()]);
        }

        if ($connectionOnly) {
            return $redirect->with('success', 'Connection check completed.');
        }

        return $redirect->with(['scan_run_id' => $run->id, 'success' => 'Passive scan completed.']);
    }
}
