<?php

namespace App\Http\Controllers;

use App\Models\Finding;
use App\Models\Target;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\StreamedResponse;

class ReportController extends Controller
{
    public function index(Request $request)
    {
        $target = $request->integer('target_id')
            ? Target::findOrFail($request->integer('target_id'))
            : null;
        $targets = Target::latest()->get();
        $findings = Finding::with('target')
            ->when($target, fn ($query) => $query->where('target_id', $target->id))
            ->latest()
            ->get();
        $sessions = $target ? $target->sessions()->latest()->get() : collect();

        return view('report.index', compact('target', 'targets', 'findings', 'sessions'));
    }

    public function csv(Request $request): StreamedResponse
    {
        $findings = Finding::with('target')
            ->when($request->integer('target_id'), fn ($query, $id) => $query->where('target_id', $id))
            ->latest()
            ->get();

        return response()->streamDownload(function () use ($findings) {
            $output = fopen('php://output', 'w');
            fputcsv($output, ['ID', 'Title', 'Target', 'Component', 'URL', 'Category', 'Severity', 'Status', 'Source', 'Evidence', 'AI Interpretation', 'Assessor Justification', 'Assessor', 'Remediation']);
            foreach ($findings as $finding) {
                fputcsv($output, [
                    $finding->id, $finding->title, $finding->target->name,
                    $finding->affected_component, $finding->affected_url,
                    $finding->category, $finding->severity, $finding->status,
                    $finding->source, $finding->evidence, $finding->ai_interpretation,
                    $finding->justification, $finding->assessor_name, $finding->remediation,
                ]);
            }
            fclose($output);
        }, 'coolmaster-assessment.csv', ['Content-Type' => 'text/csv']);
    }
}
