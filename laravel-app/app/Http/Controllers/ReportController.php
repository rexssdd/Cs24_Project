<?php

namespace App\Http\Controllers;

use App\Models\AssessmentSession;
use App\Models\Finding;
use App\Models\Target;
use App\Services\AssessmentReport;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\StreamedResponse;

class ReportController extends Controller
{
    public function index(Request $request, AssessmentReport $report)
    {
        $target = $request->integer('target_id')
            ? Target::findOrFail($request->integer('target_id'))
            : null;
        $targets = Target::latest()->get();
        $findings = Finding::with(['target', 'verificationHistories'])
            ->when($target, fn ($query) => $query->where('target_id', $target->id))
            ->latest()
            ->get();
        $sessions = AssessmentSession::with('target')
            ->when($target, fn ($query) => $query->whereBelongsTo($target))
            ->latest()
            ->get();
        $confirmed = $report->confirmedByPriority($findings);
        $metrics = $report->metrics($findings);
        $advisory = $target?->assessment_advisory;
        $staleDraft = $advisory && $advisory['fingerprint'] !== $report->fingerprint($target, $findings);
        $currentDraft = $staleDraft ? null : $advisory;
        $hasDemoData = $target ? $target->is_demo : $targets->contains('is_demo', true);

        return view('report.index', compact('target', 'targets', 'findings', 'sessions', 'confirmed', 'metrics', 'currentDraft', 'staleDraft', 'hasDemoData'));
    }

    public function csv(Request $request, AssessmentReport $report): StreamedResponse
    {
        $findings = $report->confirmedByPriority(Finding::with('target')
            ->where('status', 'Confirmed')
            ->when($request->integer('target_id'), fn ($query, $id) => $query->where('target_id', $id))
            ->latest()
            ->get());

        return response()->streamDownload(function () use ($findings) {
            $output = fopen('php://output', 'w');
            fputcsv($output, ['ID', 'Title', 'Target', 'Demo data', 'Component', 'URL', 'Category', 'Severity', 'Status', 'Source', 'Evidence', 'Assessor Justification', 'Assessor', 'Remediation'], escape: '');
            foreach ($findings as $finding) {
                $row = [
                    $finding->id, $finding->title, $finding->target->name,
                    $finding->target->is_demo ? 'Yes' : 'No',
                    $finding->affected_component, $finding->affected_url,
                    $finding->category, $finding->severity, $finding->status,
                    $finding->source, $finding->evidence, $finding->justification,
                    $finding->assessor_name, $finding->remediation,
                ];
                fputcsv($output, array_map(static fn ($value) => is_string($value) && preg_match('/^\s*[=+@\-]|^[\r\n\t]/', $value)
                    ? "'".$value
                    : $value, $row), escape: '');
            }
            fclose($output);
        }, 'coolmaster-assessment.csv', ['Content-Type' => 'text/csv']);
    }
}
