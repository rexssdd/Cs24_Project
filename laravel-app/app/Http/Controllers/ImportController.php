<?php

namespace App\Http\Controllers;

use App\Models\Finding;
use App\Models\Target;
use App\Services\AiAdvisoryService;
use App\Services\AssessmentEvidenceImporter;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Validation\Rule;
use InvalidArgumentException;

class ImportController extends Controller
{
    public function index()
    {
        return view('imports.index', [
            'targets' => Target::where('active', true)->latest()->get(),
        ]);
    }

    public function store(Request $request, AiAdvisoryService $ai, AssessmentEvidenceImporter $importer)
    {
        $validated = $request->validate([
            'target_id' => 'required|exists:targets,id',
            'source' => 'required|in:ZAP,Nmap',
            'file' => 'required|file|max:10240',
            'category' => ['nullable', Rule::in(Finding::CATEGORIES)],
        ]);
        $raw = $request->file('file')->get();
        $target = Target::findOrFail($validated['target_id']);

        if (! $target->hasRecordedAuthorization()) {
            return back()->withErrors(['target_id' => 'The target must be active and have recorded authorization and owner approval.']);
        }

        $source = $validated['source'];
        try {
            $rows = $source === 'ZAP' ? $importer->zap($target, $raw) : $importer->nmap($target, $raw);
        } catch (InvalidArgumentException $exception) {
            return back()->withErrors(['file' => $exception->getMessage()])->withInput();
        }
        $category = $validated['category'] ?? ($source === 'Nmap' ? 'Security Configuration' : 'Application Security');

        $created = DB::transaction(function () use ($target, $rows, $source, $category, $ai): int {
            Target::query()->lockForUpdate()->findOrFail($target->id);
            $created = 0;
            foreach ($rows as $row) {
                $draft = $ai->draft($row['title'], $row['evidence'], $category, $row['affected_component'], useGroq: false);
                $finding = $target->findings()->firstOrCreate([...$row, 'source' => $source], [
                    'category' => $category,
                    'severity' => $draft['severity'],
                    'status' => 'Needs Review',
                    'ai_interpretation' => $draft['interpretation'],
                    'remediation' => $draft['remediation'],
                ]);
                $created += (int) $finding->wasRecentlyCreated;
            }

            $target->sessions()->create([
                'name' => $source.' evidence import',
                'methodology' => 'Reviewed the uploaded export against the registered scope. Stored selected technical metadata locally.',
                'status' => 'Completed',
                'evidence' => count($rows)." in-scope observation(s) in export, {$created} new.",
            ]);

            return $created;
        });

        return redirect()->route('imports.index')->with('success', "Imported {$created} new candidate finding(s).");
    }
}
