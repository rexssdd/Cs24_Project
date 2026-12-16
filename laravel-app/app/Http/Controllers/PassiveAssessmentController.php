<?php

namespace App\Http\Controllers;

use App\Models\AssessmentSession;
use App\Models\Target;
use App\Services\PassiveHttpAssessmentService;
use App\Services\ZapBaselineAssessmentService;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use RuntimeException;

class PassiveAssessmentController extends Controller
{
    public function redirectToTarget(Target $target): RedirectResponse
    {
        return redirect()->to(route('targets.index').'#target-'.$target->id);
    }

    public function store(
        Request $request,
        Target $target,
        PassiveHttpAssessmentService $assessment,
        ZapBaselineAssessmentService $zap,
    ): RedirectResponse {
        $validated = $request->validate([
            'check' => 'sometimes|in:connection,passive,ports,zap',
            'page_path' => 'nullable|string|max:255',
        ]);
        $zapScan = ($validated['check'] ?? 'passive') === 'zap';
        $connectionOnly = ($validated['check'] ?? 'passive') === 'connection';
        $portCheck = ($validated['check'] ?? 'passive') === 'ports';
        $redirect = redirect()->to(route('targets.index').'#target-'.$target->id)
            ->with('scan_target_id', $target->id);

        if ($zapScan) {
            try {
                $run = $zap->start($target);
            } catch (RuntimeException $exception) {
                return $redirect->withErrors(['assessment' => $exception->getMessage()]);
            }

            return $redirect->with([
                'scan_run_id' => $run->id,
                'success' => 'ZAP Baseline crawl started.',
            ]);
        }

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

    public function zapStatus(
        Target $target,
        AssessmentSession $run,
        ZapBaselineAssessmentService $zap,
    ): JsonResponse {
        abort_unless($run->target_id === $target->id && $run->name === AssessmentSession::ZAP_BASELINE_NAME, 404);

        return response()->json($zap->refresh($run), headers: ['Cache-Control' => 'no-store']);
    }
}
