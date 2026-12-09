<?php

namespace App\Http\Controllers;

use App\Models\AssessmentSession;
use App\Models\Finding;
use App\Models\Target;
use App\Services\AiAdvisoryService;
use App\Services\DataSanitizer;
use Illuminate\Http\Request;

class ImportController extends Controller
{
    public function index()
    {
        return view('imports.index', [
            'targets' => Target::where('active', true)->latest()->get(),
        ]);
    }

    public function store(Request $request, AiAdvisoryService $ai, DataSanitizer $sanitizer)
    {
        $validated = $request->validate([
            'target_id' => 'required|exists:targets,id',
            'source' => 'required|in:ZAP,Nmap',
            'file' => 'required|file|max:10240',
        ]);
        $raw = $request->file('file')->get();
        $created = 0;
        $target = Target::findOrFail($validated['target_id']);

        if (! $target->active || trim($target->authorization_ref) === '' || trim((string) $target->owner_approval_ref) === '') {
            return back()->withErrors(['target_id' => 'The target must be active and have recorded authorization and owner approval.']);
        }

        if ($validated['source'] === 'ZAP') {
            $payload = json_decode($raw, true);
            $alerts = is_array($payload) && array_is_list($payload)
                ? $payload
                : ($payload['site'][0]['alerts'] ?? []);
            foreach ($alerts as $alert) {
                $title = $alert['name'] ?? $alert['alert'] ?? 'ZAP Finding';
                $evidence = $sanitizer->redact(json_encode($alert, JSON_UNESCAPED_UNICODE));
                $component = $alert['uri'] ?? 'Unknown URL';
                $draft = $ai->draft($title, $evidence, 'Application Security', $component);
                Finding::create([
                    'target_id' => $validated['target_id'],
                    'title' => $title,
                    'affected_component' => $component,
                    'affected_url' => $alert['uri'] ?? null,
                    'category' => 'Application Security',
                    'severity' => $draft['severity'],
                    'status' => 'Needs Review',
                    'evidence' => $evidence,
                    'ai_interpretation' => $draft['interpretation'],
                    'remediation' => $draft['remediation'],
                    'source' => 'ZAP',
                ]);
                $created++;
            }
        } else {
            foreach (preg_split('/\R/', $raw) as $line) {
                if (! str_contains(strtolower($line), '/tcp') || ! preg_match('/\bopen\b/i', $line)) {
                    continue;
                }
                $draft = $ai->draft('Exposed service: '.$line, $line, 'Security Configuration', 'Authorized host');
                Finding::create([
                    'target_id' => $validated['target_id'],
                    'title' => 'Exposed service: '.trim($line),
                    'affected_component' => 'Host service',
                    'category' => 'Security Configuration',
                    'severity' => $draft['severity'],
                    'status' => 'Needs Review',
                    'evidence' => $sanitizer->redact($line),
                    'ai_interpretation' => $draft['interpretation'],
                    'reproduction_notes' => 'Verify whether this port and service are explicitly in the approved scope.',
                    'remediation' => $draft['remediation'],
                    'source' => 'Nmap',
                ]);
                $created++;
            }
        }

        AssessmentSession::create([
            'target_id' => $target->id,
            'name' => $validated['source'].' evidence import',
            'methodology' => "Imported {$created} candidate observation(s) from an authorized {$validated['source']} assessment export. Evidence was redacted before storage.",
            'status' => 'Completed',
        ]);

        return redirect()->route('imports.index')->with('success', "Imported {$created} candidate finding(s).");
    }
}
