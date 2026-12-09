<?php

namespace App\Http\Controllers;

use App\Models\Finding;
use App\Models\Target;
use App\Services\AiAdvisoryService;
use App\Services\DataSanitizer;
use Illuminate\Http\Request;

class FindingController extends Controller
{
    public function index()
    {
        return view('findings.index', [
            'targets' => Target::where('active', true)->latest()->get(),
            'findings' => Finding::with('target')->latest()->get(),
        ]);
    }

    public function store(Request $request, AiAdvisoryService $ai, DataSanitizer $sanitizer)
    {
        $validated = $request->validate([
            'target_id' => 'required|exists:targets,id',
            'title' => 'required|string|max:300',
            'affected_component' => 'required|string|max:300',
            'category' => 'required|string|max:100',
            'severity' => 'required|in:Low,Medium,High,Critical',
            'evidence' => 'required|string|max:10000',
            'reproduction_notes' => 'nullable|string|max:5000',
            'remediation' => 'nullable|string|max:5000',
        ]);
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
        $finding->load('target');

        return view('findings.show', compact('finding'));
    }

    public function update(Request $request, Finding $finding, DataSanitizer $sanitizer)
    {
        $validated = $request->validate([
            'status' => 'required|in:Confirmed,Rejected,Needs Review',
            'severity' => 'required|in:Low,Medium,High,Critical',
            'justification' => 'nullable|string|max:5000',
            'remediation' => 'nullable|string|max:5000',
        ]);
        $finding->update([
            ...$validated,
            'justification' => $sanitizer->redact($validated['justification'] ?? ''),
            'remediation' => $sanitizer->redact($validated['remediation'] ?? ''),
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
        $result = $ai->draft(
            $validated['title'] ?? '',
            $validated['evidence'] ?? '',
            $validated['category'] ?? '',
            $validated['affected_component'] ?? '',
        );

        return response()->json([...$result, 'disclaimer' => 'Advisory only; a human assessor must verify this finding.']);
    }
}
