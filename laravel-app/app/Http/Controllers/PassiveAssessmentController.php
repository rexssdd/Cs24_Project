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
            $count === 0 => 'Passive scan completed. The sampled response had no baseline header or cookie observations.',
            default => "Passive scan completed with {$count} candidate observations.",
        };

        return $redirect->with('success', $message);
    }
}
