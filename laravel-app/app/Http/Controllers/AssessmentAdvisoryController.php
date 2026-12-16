<?php

namespace App\Http\Controllers;

use App\Models\Finding;
use App\Models\Target;
use App\Services\AiAdvisoryService;
use App\Services\AssessmentReport;
use App\Services\DataSanitizer;
use App\Services\PassiveHttpAssessmentService;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;

class AssessmentAdvisoryController extends Controller
{
    public function analyze(Request $request, Finding $finding, AiAdvisoryService $ai, DataSanitizer $sanitizer): RedirectResponse
    {
        abort_if($finding->source === PassiveHttpAssessmentService::FINDING_SOURCE, 403);

        $validated = $request->validate([
            'evidence_excerpt' => 'required|string|max:2000',
            'approved_excerpt' => 'accepted',
        ]);
        $target = $finding->target;
        abort_unless($target->hasRecordedAuthorization(), 403);

        $excerpt = $sanitizer->redact($validated['evidence_excerpt']);
        $category = in_array($finding->category, Finding::CATEGORIES, true) ? $finding->category : 'Application Security';
        $draft = $ai->draft($category.' observation', $excerpt, $category, 'Authorized application');
        $finding->forceFill(['ai_advisory' => [...$draft, 'generated_at' => now()->toIso8601String()]])->save();

        return redirect()->route('findings.show', $finding)
            ->with('success', $draft['provider'].' advisory saved.');
    }

    public function summarize(Target $target, AiAdvisoryService $ai, AssessmentReport $report): RedirectResponse
    {
        abort_unless($target->hasRecordedAuthorization(), 403);
        $findings = $target->findings()->get();
        if ($findings->isEmpty()) {
            return back()->withErrors(['advisory' => 'Add assessment findings before drafting an executive summary.']);
        }

        $fingerprint = $report->fingerprint($target, $findings);
        $cached = $target->assessment_advisory;
        if (($cached['fingerprint'] ?? null) !== $fingerprint || (($cached['provider'] ?? null) === 'Local guidance' && filled(config('services.groq.key')) && empty($cached['reviewed_at']))) {
            $draft = $ai->summarize($report->metrics($findings));
            // Recheck after the HTTP request so a slower draft cannot replace a newer or reviewed one.
            DB::transaction(function () use ($target, $fingerprint, $draft, $report): void {
                $current = Target::query()->lockForUpdate()->findOrFail($target->id);
                $cached = $current->assessment_advisory;
                if ($report->fingerprint($current, $current->findings()->get()) !== $fingerprint
                    || (($cached['fingerprint'] ?? null) === $fingerprint
                        && (($cached['provider'] ?? null) === 'Groq' || filled($cached['reviewed_at'] ?? null)))) {
                    return;
                }

                $current->forceFill(['assessment_advisory' => [
                    ...$draft,
                    'fingerprint' => $fingerprint,
                    'version' => (string) Str::uuid(),
                    'generated_at' => now()->toIso8601String(),
                ]])->save();
            });
        }

        return redirect()->route('report.index', ['target_id' => $target->id]);
    }

    public function approve(Request $request, Target $target, AssessmentReport $report): RedirectResponse
    {
        $validated = $request->validate([
            'draft_version' => 'required|string',
            'reviewer' => 'required|string|max:150',
        ]);
        abort_unless($target->hasRecordedAuthorization(), 403);

        $approved = DB::transaction(function () use ($target, $validated, $report): bool {
            $current = Target::query()->lockForUpdate()->findOrFail($target->id);
            $draft = $current->assessment_advisory;
            if (($draft['version'] ?? null) !== $validated['draft_version']
                || $draft['fingerprint'] !== $report->fingerprint($current, $current->findings()->get())) {
                return false;
            }

            $current->forceFill(['assessment_advisory' => [
                ...$draft,
                'reviewed_by' => $validated['reviewer'],
                'reviewed_at' => now()->toIso8601String(),
            ]])->save();

            return true;
        });

        $redirect = redirect()->route('report.index', ['target_id' => $target->id]);

        return $approved
            ? $redirect->with('success', 'Executive summary approved for the report.')
            : $redirect->withErrors(['advisory' => 'The assessment or summary changed. Review the current draft before approving it.']);
    }
}
