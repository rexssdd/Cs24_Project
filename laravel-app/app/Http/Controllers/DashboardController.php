<?php

namespace App\Http\Controllers;

use App\Models\AssessmentSession;
use App\Models\Finding;
use App\Models\Target;
use App\Services\AssessmentReport;
use App\Services\DataSanitizer;
use Illuminate\Http\Request;
use Illuminate\Validation\Rule;

class DashboardController extends Controller
{
    public function __invoke(Request $request, AssessmentReport $report)
    {
        $targets = Target::latest()->get();
        $target = match ($request->query('target_id')) {
            null => $targets->first(fn (Target $item) => ! $item->is_demo) ?? $targets->first(),
            'all' => null,
            default => Target::findOrFail($request->integer('target_id')),
        };
        $findings = Finding::with('target')
            ->when($target, fn ($query) => $query->whereBelongsTo($target))
            ->latest()->get();
        $sessions = AssessmentSession::with('target')
            ->when($target, fn ($query) => $query->whereBelongsTo($target))
            ->latest()->get();
        $metrics = $report->metrics($findings);
        $summary = [
            'sessions' => $sessions->count(),
            'findings' => $findings->count(),
            'assisted' => $findings->filter(fn (Finding $finding) => ($finding->ai_advisory['provider'] ?? null) === 'Groq')->count(),
            'confirmed' => $metrics['confirmed'],
            'rejected' => $metrics['rejected'],
            'needs_review' => $metrics['pending'],
            'severity' => $metrics['confirmed_by_severity'],
        ];
        $coverage = $sessions->whereNotNull('category')->whereNotNull('evidence')->groupBy('target_id')
            ->map(fn ($records) => $records->pluck('category')->unique()->values());

        return view('dashboard', compact('target', 'targets', 'findings', 'sessions', 'summary', 'coverage'));
    }

    public function storeSession(Request $request, DataSanitizer $sanitizer)
    {
        $validated = $request->validate([
            'target_id' => 'required|exists:targets,id',
            'name' => 'required|string|max:200',
            'methodology' => 'required|string|max:5000',
            'category' => ['required', Rule::in(Finding::CATEGORIES)],
            'evidence' => 'required|string|max:5000',
        ]);
        $target = Target::findOrFail($validated['target_id']);
        abort_unless($target->hasRecordedAuthorization(), 403);
        $target->sessions()->create([
            ...$validated,
            'methodology' => $sanitizer->redact($validated['methodology']),
            'evidence' => $sanitizer->redact($validated['evidence']),
            'status' => 'Completed',
        ]);

        return redirect()->route('dashboard')->with('success', 'Assessment session recorded.');
    }
}
