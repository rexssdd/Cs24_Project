<?php

namespace App\Http\Controllers;

use App\Models\Finding;
use App\Models\Target;
use App\Models\VerificationHistory;
use App\Services\AiAdvisoryService;
use App\Services\DataSanitizer;
use Illuminate\Http\Request;

class FindingController extends Controller
{
    public function index(Request $request)
    {
        return view('findings.index', [
            'targets' => Target::where('active', true)->latest()->get(),
            'findings' => Finding::with('target')
                ->when($request->filled('severity'), fn ($query) => $query->where('severity', $request->string('severity')))
                ->when($request->filled('status'), fn ($query) => $query->where('status', $request->string('status')))
                ->when($request->filled('source'), fn ($query) => $query->where('source', $request->string('source')))
                ->latest()
                ->get(),
        ]);
    }

    public function store(Request $request, AiAdvisoryService $ai, DataSanitizer $sanitizer)
    {
        $validated = $request->validate([
            'target_id' => 'required|exists:targets,id',
            'title' => 'required|string|max:300',
            'affected_component' => 'required|string|max:300',
            'category' => 'required|string|max:100',
            'severity' => 'required|in:Informational,Low,Medium,High,Critical',
            'evidence' => 'required|string|max:10000',
            'reproduction_notes' => 'nullable|string|max:5000',
            'remediation' => 'nullable|string|max:5000',
        ]);
        $target = Target::findOrFail($validated['target_id']);
        if (! $target->active || trim($target->authorization_ref) === '' || trim((string) $target->owner_approval_ref) === '') {
            return back()->withErrors(['target_id' => 'The target must be active and have recorded authorization and owner approval.'])->withInput();
        }
        $evidence = $sanitizer->redact($validated['evidence']);
        $draft = $ai->draft($validated['title'], $evidence, $validated['category'], $validated['affected_component']);
        $finding = Finding::create([
            ...$validated,
            'status' => 'Needs Review',
            'evidence' => $evidence,
            'reproduction_notes' => $sanitizer->redact($validated['reproduction_notes'] ?? ''),
            'remediation' => $sanitizer->redact($validated['remediation'] ?: $draft['remediation']),
            'ai_interpretation' => $draft['interpretation'],
            'source' => 'Manual',
        ]);

        return redirect()->route('findings.show', $finding);
    }

    public function show(Finding $finding)
    {
        $finding->load(['target', 'verificationHistories']);

        return view('findings.show', compact('finding'));
    }

    public function update(Request $request, Finding $finding, DataSanitizer $sanitizer)
    {
        $validated = $request->validate([
            'status' => 'required|in:Confirmed,Rejected,Needs Review',
            'severity' => 'required|in:Informational,Low,Medium,High,Critical',
            'justification' => 'nullable|string|max:5000',
            'remediation' => 'nullable|string|max:5000',
            'assessor_name' => 'nullable|string|max:150',
        ]);
        $sanitizedAssessor = $sanitizer->redact($validated['assessor_name'] ?? '');
        VerificationHistory::create([
            'finding_id' => $finding->id,
            'previous_status' => $finding->status,
            'status' => $validated['status'],
            'previous_severity' => $finding->severity,
            'severity' => $validated['severity'],
            'justification' => $sanitizer->redact($validated['justification'] ?? ''),
            'assessor_name' => $sanitizedAssessor,
        ]);
        $finding->update([
            ...$validated,
            'justification' => $sanitizer->redact($validated['justification'] ?? ''),
            'remediation' => $sanitizer->redact($validated['remediation'] ?? ''),
            'assessor_name' => $sanitizedAssessor,
            'verified_at' => now(),
        ]);

        return redirect()->route('findings.show', $finding)->with('success', 'Finding verification saved.');
    }

    public function draft(Request $request, AiAdvisoryService $ai)
    {
        $validated = $request->validate([
            'title' => 'nullable|string|max:300',
            'evidence' => 'nullable|string|max:10000',
            'category' => 'nullable|string|max:100',
            'affected_component' => 'nullable|string|max:300',
        ]);
        $sanitizer = app(DataSanitizer::class);
        $result = $ai->draft(
            $sanitizer->redact($validated['title'] ?? ''),
            $sanitizer->redact($validated['evidence'] ?? ''),
            $sanitizer->redact($validated['category'] ?? ''),
            $sanitizer->redact($validated['affected_component'] ?? ''),
        );

        return response()->json([...$result, 'disclaimer' => 'Advisory only; a human assessor must verify this finding.']);
    }
}
