<?php

namespace App\Http\Controllers;

use App\Models\Finding;
use App\Models\Target;
use App\Services\PassiveHttpAssessmentService;
use Illuminate\Database\Eloquent\Relations\HasMany;
use Illuminate\Http\Request;
use Illuminate\View\View;

class TargetController extends Controller
{
    public function index(): View
    {
        $targets = Target::query()
            ->with([
                'sessions' => fn (HasMany $sessions): HasMany => $sessions
                    ->whereIn('name', [PassiveHttpAssessmentService::SESSION_NAME, PassiveHttpAssessmentService::LOCAL_SESSION_NAME])
                    ->where('status', 'Completed')
                    ->latest()
                    ->orderByDesc('id')
                    ->limit(1),
                'connectionChecks' => fn (HasMany $sessions): HasMany => $sessions
                    ->where('status', 'Completed')
                    ->latest()
                    ->orderByDesc('id')
                    ->limit(1),
            ])
            ->latest()
            ->orderByDesc('id')
            ->get();

        $findingIds = $targets
            ->flatMap(fn (Target $target): array => $target->sessions->first()?->scan_result['finding_ids'] ?? [])
            ->unique()
            ->all();
        $scanFindings = Finding::query()
            ->whereKey($findingIds)
            ->where('source', PassiveHttpAssessmentService::FINDING_SOURCE)
            ->orderBy('id')
            ->get()
            ->groupBy('target_id');

        return view('targets.index', compact('targets', 'scanFindings'));
    }

    public function store(Request $request)
    {
        $validated = $request->validateWithBag('targetRegistration', [
            'name' => 'required|string|max:150',
            'url' => 'required|url|max:255',
            'permitted_ports' => ['nullable', 'string', 'max:255', 'regex:/^\d{1,5}(?:\s*,\s*\d{1,5})*$/'],
            'authorization_ref' => 'required|string|max:255',
            'owner_approval_ref' => 'required|string|max:255',
            'module_boundaries' => 'required|string|max:5000',
            'scope_exclusions' => 'nullable|string|max:5000',
            'assessment_notes' => 'nullable|string|max:5000',
        ]);

        $parsed = parse_url($validated['url']);
        if (! in_array($parsed['scheme'] ?? '', ['http', 'https'], true) || ! isset($parsed['host']) || isset($parsed['user']) || isset($parsed['pass']) || isset($parsed['query']) || isset($parsed['fragment'])) {
            return back()->withErrors(['url' => 'Use an HTTP or HTTPS URL without credentials, a query, or a fragment.'], 'targetRegistration')->withInput();
        }

        $defaultPort = $parsed['port'] ?? ($parsed['scheme'] === 'https' ? 443 : 80);
        $ports = array_unique(array_map('intval', explode(',', $validated['permitted_ports'] ?? (string) $defaultPort)));
        $portList = implode(', ', $ports);
        if (min($ports) < 1 || max($ports) > 65535 || ! in_array($defaultPort, $ports, true) || strlen($portList) > 255) {
            return back()->withErrors(['permitted_ports' => 'Ports must be 1 to 65535 and include the registered URL port.'], 'targetRegistration')->withInput();
        }
        Target::create([
            ...$validated,
            'host' => $parsed['host'],
            'permitted_ports' => $portList,
            'active' => true,
        ]);

        return redirect()->route('targets.index')->with('success', 'Authorized target registered.');
    }
}
