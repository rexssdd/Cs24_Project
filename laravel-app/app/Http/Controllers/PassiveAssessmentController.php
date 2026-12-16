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
            $count = $assessment->assess($target, $connectionOnly);
        } catch (RuntimeException $exception) {
            return $redirect->withErrors(['assessment' => $exception->getMessage()]);
        }

        $message = match (true) {
            $connectionOnly => 'Connection check completed.',
            $count === 0 => 'Passive scan completed. No alerts were detected in the sampled response.',
            $count === 1 => 'Passive scan completed with 1 alert.',
            default => "Passive scan completed with {$count} alerts.",
        };

        return $redirect->with('success', $message);
    }
}
