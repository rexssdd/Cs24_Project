<?php

namespace App\Http\Controllers;

use App\Models\Finding;
use App\Models\Target;
use App\Models\VerificationHistory;
use App\Services\AiAdvisoryService;
use App\Services\DataSanitizer;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Validation\Rule;

class FindingController extends Controller
{
    public function index(Request $request)
    {
        return view('findings.index', [
            'targets' => Target::where('active', true)->latest()->get(),
            'findings' => Finding::with('target')
                ->when($request->integer('target_id'), fn ($query, $id) => $query->where('target_id', $id))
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
            'title' => 'required|string|max:255',
            'affected_component' => 'required|string|max:255',
            'category' => ['required', Rule::in(Finding::CATEGORIES)],
            'severity' => 'required|in:Informational,Low,Medium,High,Critical',
            'evidence' => 'required|string|max:10000',
            'reproduction_notes' => 'nullable|string|max:5000',
            'remediation' => 'nullable|string|max:5000',
        ]);
        $target = Target::findOrFail($validated['target_id']);
        if (! $target->hasRecordedAuthorization()) {
            return back()->withErrors(['target_id' => 'The target must be active and have recorded authorization and owner approval.'])->withInput();
        }
        $evidence = $sanitizer->redact($validated['evidence']);
        $draft = $ai->draft($validated['title'], $evidence, $validated['category'], $validated['affected_component'], useGroq: false);
        $finding = Finding::create([
            ...$validated,
            'status' => 'Needs Review',
            'evidence' => $evidence,
            'reproduction_notes' => $sanitizer->redact($validated['reproduction_notes'] ?? ''),
            'remediation' => $sanitizer->redact(($validated['remediation'] ?? '') ?: $draft['remediation']),
            'ai_interpretation' => $draft['interpretation'],
            'source' => 'Manual',
        ]);

        return redirect()->route('findings.show', $finding);
    }

    public function show(Finding $finding, DataSanitizer $sanitizer)
    {
        $finding->load(['target', 'verificationHistories']);

        $zapExcerpt = null;
        if ($finding->source === 'ZAP' && $finding->target->hasRecordedAuthorization()) {
            $path = parse_url($finding->affected_url ?? '', PHP_URL_PATH);
            preg_match('~^Endpoint: ([A-Z]{3,10}) https?://~m', $finding->evidence ?? '', $matches);
            $endpoint = $path ? trim(($matches[1] ?? '').' '.$path) : 'the recorded endpoint';
            $title = $finding->title;
            $zapExcerpt = $sanitizer->redact("OWASP ZAP reported \"{$title}\" for {$endpoint}. This is a scanner observation. The affected behavior and security impact require assessor verification.");
        }

        return view('findings.show', compact('finding', 'zapExcerpt'));
    }

    public function update(Request $request, Finding $finding, DataSanitizer $sanitizer)
    {
        $validated = $request->validate([
            'status' => 'required|in:Confirmed,Rejected,Needs Review',
            'severity' => 'required|in:Informational,Low,Medium,High,Critical',
            'category' => ['sometimes', Rule::in([...Finding::CATEGORIES, $finding->category])],
            'justification' => 'nullable|string|max:5000',
            'remediation' => 'nullable|string|max:5000',
            'assessor_name' => 'nullable|string|max:150',
        ]);
        DB::transaction(function () use ($finding, $validated, $sanitizer): void {
            $current = Finding::query()->lockForUpdate()->findOrFail($finding->id);
            $assessor = $sanitizer->redact($validated['assessor_name'] ?? '');
            $justification = $sanitizer->redact($validated['justification'] ?? '');
            VerificationHistory::create([
                'finding_id' => $current->id,
                'previous_status' => $current->status,
                'status' => $validated['status'],
                'previous_severity' => $current->severity,
                'severity' => $validated['severity'],
                'justification' => $justification,
                'assessor_name' => $assessor,
            ]);
            $current->update([
                ...$validated,
                'justification' => $justification,
                'remediation' => $sanitizer->redact($validated['remediation'] ?? $current->remediation),
                'assessor_name' => $assessor,
                'verified_at' => $validated['status'] === 'Needs Review' ? null : now(),
            ]);
        });

        return redirect()->route('findings.show', $finding)->with('success', 'Finding verification saved.');
    }

    public function draft(Request $request, AiAdvisoryService $ai)
    {
        $validated = $request->validate([
            'title' => 'nullable|string|max:300',
            'evidence' => 'nullable|string|max:10000',
            'category' => 'nullable|string|max:100',
            'affected_component' => 'nullable|string|max:300',
            'approved_excerpt' => 'sometimes|accepted',
        ]);
        $sanitizer = app(DataSanitizer::class);
        $result = $ai->draft(
            $sanitizer->redact($validated['title'] ?? ''),
            $sanitizer->redact($validated['evidence'] ?? ''),
            $sanitizer->redact($validated['category'] ?? ''),
            $sanitizer->redact($validated['affected_component'] ?? ''),
            useGroq: isset($validated['approved_excerpt']),
        );

        return response()->json([...$result, 'disclaimer' => 'Advisory only; a human assessor must verify this finding.']);
    }
}
