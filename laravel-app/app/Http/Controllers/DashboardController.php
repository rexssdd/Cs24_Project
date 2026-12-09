<?php

namespace App\Http\Controllers;

use App\Models\AssessmentSession;
use App\Models\Finding;
use App\Models\Target;
use Illuminate\Http\Request;

class DashboardController extends Controller
{
    public function __invoke()
    {
        $targets = Target::latest()->get();
        $findings = Finding::with('target')->latest()->get();
        $sessions = AssessmentSession::with('target')->latest()->get();
        $summary = [
            'targets' => $targets->count(),
            'sessions' => $sessions->count(),
            'findings' => $findings->count(),
            'confirmed' => $findings->where('status', 'Confirmed')->count(),
            'rejected' => $findings->where('status', 'Rejected')->count(),
            'needs_review' => $findings->where('status', 'Needs Review')->count(),
            'critical' => $findings->where('severity', 'Critical')->count(),
            'high' => $findings->where('severity', 'High')->count(),
            'medium' => $findings->where('severity', 'Medium')->count(),
            'low' => $findings->where('severity', 'Low')->count(),
            'informational' => $findings->where('severity', 'Informational')->count(),
        ];

        return view('dashboard', compact('targets', 'findings', 'sessions', 'summary'));
    }

    public function storeSession(Request $request)
    {
        $validated = $request->validate([
            'target_id' => 'required|exists:targets,id',
            'name' => 'required|string|max:200',
            'methodology' => 'required|string|max:5000',
        ]);
        AssessmentSession::create($validated);

        return redirect()->route('dashboard')->with('success', 'Assessment session recorded.');
    }
}
