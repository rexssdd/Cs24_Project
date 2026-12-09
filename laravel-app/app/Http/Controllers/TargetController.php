<?php

namespace App\Http\Controllers;

use App\Models\Target;
use Illuminate\Http\Request;

class TargetController extends Controller
{
    public function index()
    {
        return view('targets.index', ['targets' => Target::latest()->get()]);
    }

    public function store(Request $request)
    {
        $validated = $request->validate([
            'name' => 'required|string|max:150',
            'url' => 'required|url|max:500',
            'permitted_ports' => 'nullable|string|max:500',
            'authorization_ref' => 'required|string|max:500',
            'owner_approval_ref' => 'required|string|max:500',
            'module_boundaries' => 'required|string|max:5000',
            'scope_exclusions' => 'nullable|string|max:5000',
            'assessment_notes' => 'nullable|string|max:5000',
        ]);

        $parsed = parse_url($validated['url']);
        if (! in_array($parsed['scheme'] ?? '', ['http', 'https'], true) || ! isset($parsed['host'])) {
            return back()->withErrors(['url' => 'URL must use HTTP or HTTPS.'])->withInput();
        }

        $ports = array_filter(array_unique(array_map('trim', explode(',', $validated['permitted_ports'] ?? ''))));
        Target::create([
            ...$validated,
            'host' => $parsed['host'],
            'permitted_ports' => implode(', ', $ports),
            'active' => true,
        ]);

        return redirect()->route('targets.index')->with('success', 'Authorized target registered.');
    }
}
