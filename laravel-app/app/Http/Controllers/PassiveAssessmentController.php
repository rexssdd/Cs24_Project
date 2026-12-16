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
        $validated = $request->validate([
            'check' => 'sometimes|in:connection,passive,ports',
            'page_path' => 'nullable|string|max:255',
        ]);
        $connectionOnly = ($validated['check'] ?? 'passive') === 'connection';
        $portCheck = ($validated['check'] ?? 'passive') === 'ports';
        $redirect = redirect()->to(route('targets.index').'#target-'.$target->id)
            ->with('scan_target_id', $target->id);

        try {
            $run = $portCheck
                ? $assessment->checkApprovedPorts($target)
                : $assessment->assess($target, $connectionOnly, $validated['page_path'] ?? null);
        } catch (RuntimeException $exception) {
            return $redirect->withErrors(['assessment' => $exception->getMessage()])
                ->withInput($request->only('page_path'));
        }

        if ($portCheck) {
            return $redirect->with(['port_check_run_id' => $run->id, 'success' => 'Approved-port check completed.']);
        }

        if ($connectionOnly) {
            return $redirect->with('success', 'Connection check completed.');
        }

        return $redirect->with(['scan_run_id' => $run->id, 'success' => 'Passive scan completed.']);
    }
}
