<?php

namespace App\Http\Controllers;

use App\Models\AssessmentSession;
use App\Models\Finding;
use App\Models\Target;
use App\Services\PassiveHttpAssessmentService;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Relations\HasMany;
use Illuminate\Http\Request;
use Illuminate\View\View;

class TargetController extends Controller
{
    public function index(Request $request): View
    {
        $scanRunId = $request->session()->get('scan_run_id');
        $targets = Target::query()
            ->withCount('findings')
            ->with([
                'sessions' => fn (HasMany $sessions): HasMany => $sessions
                    ->whereIn('name', [
                        PassiveHttpAssessmentService::SESSION_NAME,
                        PassiveHttpAssessmentService::LOCAL_SESSION_NAME,
                        AssessmentSession::ZAP_BASELINE_NAME,
                    ])
                    ->whereIn('status', ['Completed', 'In Progress', 'Failed'])
                    ->when($scanRunId, fn (Builder $query): Builder => $query
                        ->orderByRaw('CASE WHEN assessment_sessions.id = ? THEN 0 ELSE 1 END', [$scanRunId]))
                    ->latest()
                    ->orderByDesc('id')
                    ->limit(1),
                'connectionChecks' => fn (HasMany $sessions): HasMany => $sessions
                    ->where('status', 'Completed')
                    ->latest()
                    ->orderByDesc('id')
                    ->limit(1),
                'portChecks' => fn (HasMany $sessions): HasMany => $sessions
                    ->where('status', 'Completed')
                    ->latest()
                    ->orderByDesc('id')
                    ->limit(1),
            ])
            ->latest()
            ->orderByDesc('id')
            ->get();

        $findingIds = $targets
            ->flatMap(fn (Target $target): array => $target->sessions->first()?->alertIds() ?? [])
            ->unique()
            ->all();
        $linkedFindings = Finding::query()
            ->whereKey($findingIds)
            ->get()
            ->keyBy('id');
        $scanFindings = $targets->mapWithKeys(function (Target $target) use ($linkedFindings): array {
            $alerts = $linkedFindings->only($target->sessions->first()?->alertIds() ?? [])
                ->where('target_id', $target->id);

            return [$target->id => $alerts];
        });
        $portFindingIds = $targets
            ->flatMap(fn (Target $target): array => $target->portChecks->first()?->alertIds() ?? [])
            ->unique()
            ->all();
        $linkedPortFindings = Finding::query()
            ->whereKey($portFindingIds)
            ->get()
            ->keyBy('id');
        $portFindings = $targets->mapWithKeys(function (Target $target) use ($linkedPortFindings): array {
            $alerts = $linkedPortFindings->only($target->portChecks->first()?->alertIds() ?? [])
                ->where('target_id', $target->id);

            return [$target->id => $alerts];
        });

        return view('targets.index', compact('targets', 'scanFindings', 'portFindings', 'scanRunId'));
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
        if (min($ports) < 1 || max($ports) > 65535 || ! in_array($defaultPort, $ports, true) || count($ports) > 16 || strlen($portList) > 255) {
            return back()->withErrors(['permitted_ports' => 'List 1 to 16 ports from 1 to 65535, including the registered URL port.'], 'targetRegistration')->withInput();
        }
        Target::create([
            ...$validated,
            'host' => $parsed['host'],
            'permitted_ports' => $portList,
            'active' => true,
        ]);

        return redirect()->route('targets.index')->with('success', 'Authorized target registered.');
    }

    public function updateScope(Request $request, Target $target)
    {
        $request->session()->flash('scan_target_id', $target->id);
        $validated = $request->validateWithBag('scopeUpdate', [
            'permitted_ports' => ['required', 'string', 'max:255', 'regex:/^\d{1,5}(?:\s*,\s*\d{1,5})*$/'],
            'authorization_ref' => 'required|string|max:255',
            'owner_approval_ref' => 'required|string|max:255',
        ]);

        $parts = parse_url($target->url);
        $defaultPort = $parts['port'] ?? (($parts['scheme'] ?? '') === 'https' ? 443 : 80);
        $ports = array_values(array_unique(array_map('intval', explode(',', $validated['permitted_ports']))));
        if (min($ports) < 1 || max($ports) > 65535 || ! in_array($defaultPort, $ports, true) || count($ports) > 16) {
            return redirect()->to(route('targets.index').'#target-'.$target->id)
                ->withErrors(['permitted_ports' => 'List 1 to 16 ports from 1 to 65535, including the registered URL port.'], 'scopeUpdate')
                ->withInput()
                ->with('scan_target_id', $target->id);
        }

        $target->forceFill([
            'permitted_ports' => implode(', ', $ports),
            'authorization_ref' => $validated['authorization_ref'],
            'owner_approval_ref' => $validated['owner_approval_ref'],
        ])->save();

        return redirect()->to(route('targets.index').'#target-'.$target->id)
            ->with('scan_target_id', $target->id)
            ->with('success', 'Authorized scan scope updated.');
    }
}
