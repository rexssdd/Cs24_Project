@extends('layouts.app')
@section('title', 'Assessment Report')
@section('heading', 'Assessment report')
@section('content')
    <div class="report-actions">
        <form method="get" action="{{ route('report.index') }}" class="report-picker">
            <label>Target
                <select name="target_id">
                    <option value="">All registered targets</option>
                    @foreach($targets as $option)
                        <option value="{{ $option->id }}" @selected($target?->id === $option->id)>{{ $option->name }}{{ $option->is_demo ? ' (demo)' : '' }}</option>
                    @endforeach
                </select>
            </label>
            <button class="button" type="submit">View report</button>
        </form>
        <button class="button" onclick="window.print()" type="button">Print / save PDF</button>
        <a class="button" href="{{ route('report.csv', ['target_id' => $target?->id]) }}">Export confirmed CSV</a>
    </div>

    @if($target?->hasRecordedAuthorization())
        <section class="panel advisory-panel screen-only">
            <div class="panel-head">
                <div>
                    <p class="eyebrow">Executive summary</p>
                    <h2>Assessment advisory</h2>
                </div>
                <span class="badge">{{ filled(config('services.groq.key')) ? 'Groq configured' : 'Local guidance' }}</span>
            </div>
            @if($staleDraft)
                <p role="status">Findings or scope changed. Generate a fresh draft for this report.</p>
            @elseif($currentDraft)
                <p class="advisory-copy">{{ $currentDraft['summary'] }}</p>
                <h3>Priority rationale</h3>
                <p class="advisory-copy">{{ $currentDraft['priority'] }}</p>
                <p><small>{{ $currentDraft['provider'] }} · {{ isset($currentDraft['reviewed_at']) ? 'Approved for the report' : 'Awaiting assessor approval' }}</small></p>
            @else
                <p>Draft a summary from review totals and confirmed severity and category counts.</p>
            @endif
            @if($currentDraft && ! isset($currentDraft['reviewed_at']))
                <form method="post" action="{{ route('report.advisory.approve', $target) }}" class="report-picker">
                    @csrf
                    <input type="hidden" name="draft_version" value="{{ $currentDraft['version'] }}">
                    <label>Reviewer name<input name="reviewer" maxlength="150" required></label>
                    <button class="button primary" type="submit">Approve for report</button>
                </form>
            @endif
            @if($findings->isNotEmpty() && (! $currentDraft || ($currentDraft['provider'] === 'Local guidance' && filled(config('services.groq.key')) && ! isset($currentDraft['reviewed_at']))))
                <form method="post" data-advisory-form action="{{ route('report.advisory', $target) }}">
                    @csrf
                    <button class="button primary" type="submit">{{ $currentDraft ? 'Retry with Groq' : 'Generate executive summary' }}</button>
                </form>
            @endif
        </section>
    @endif

    <article class="report-document">
        <header>
            <p class="eyebrow">{{ $target?->name ?? 'All registered targets' }}</p>
            <h2>Security Assessment Report</h2>
            @if($hasDemoData)<p class="alert">Includes synthetic demonstration data. Select an authorized assessment target for submission.</p>@endif
        </header>

        <section>
            <h3>Executive summary</h3>
            <p>{{ $metrics['confirmed'] }} confirmed · {{ $metrics['pending'] }} awaiting review · {{ $metrics['rejected'] }} rejected</p>
            @if(isset($currentDraft['reviewed_at']))
                <p class="advisory-copy">{{ $currentDraft['summary'] }}</p>
                <h4>Priority rationale</h4>
                <p class="advisory-copy">{{ $currentDraft['priority'] }}</p>
                <p><small>{{ $currentDraft['provider'] }} · Reviewed by {{ $currentDraft['reviewed_by'] }}</small></p>
            @elseif($target)
                <p>Executive narrative awaiting assessor approval.</p>
            @else
                <p>Select a target to include its reviewed executive narrative.</p>
            @endif
        </section>

        @if($target)
            <section>
                <h3>Authorization and scope</h3>
                <dl class="detail-grid">
                    <dt>Approved URL</dt><dd>{{ $target->url }}</dd>
                    <dt>Permitted ports</dt><dd>{{ $target->permitted_ports ?: 'Not specified' }}</dd>
                    <dt>Authorization</dt><dd>{{ $target->authorization_ref }}</dd>
                    <dt>Owner approval</dt><dd>{{ $target->owner_approval_ref ?: 'Not recorded' }}</dd>
                    <dt>Approved modules</dt><dd>{{ $target->module_boundaries }}</dd>
                    <dt>Scope exclusions</dt><dd>{{ $target->scope_exclusions ?: 'None recorded' }}</dd>
                    <dt>Assessment notes</dt><dd>{{ $target->assessment_notes ?: 'None recorded' }}</dd>
                </dl>
            </section>
        @endif

        <section>
            <h3>Methodology and evidence</h3>
            <p>The assessment records scope, imported tool results, manual observations, and human verification. Final remediation priority follows assessor-validated severity.</p>
            @forelse($sessions as $session)
                <div class="report-finding">
                    <strong>{{ $session->name }}</strong>
                    <p><small>{{ $session->target->name }} · {{ $session->category ?? 'Assessment activity' }} · {{ $session->created_at->toDateString() }}</small></p>
                    <p class="advisory-copy">{{ $session->methodology }}</p>
                    @if($session->evidence)<p class="advisory-copy">{{ $session->evidence }}</p>@endif
                </div>
            @empty
                <p>No assessment activity has been recorded.</p>
            @endforelse
        </section>

        <section>
            <h3>Confirmed findings and remediation priorities</h3>
            @forelse($confirmed as $finding)
                <div class="report-finding">
                    <h4>{{ $finding->title }} <span class="badge severity-{{ strtolower($finding->severity) }}">{{ $finding->severity }}</span></h4>
                    <p>{{ $finding->target->name }} · {{ $finding->category }} · {{ $finding->source }}</p>
                    <p><strong>Affected asset</strong> {{ $finding->affected_url ?: $finding->affected_component }}</p>
                    <p class="advisory-copy"><strong>Technical evidence</strong> {{ $finding->evidence }}</p>
                    <p class="advisory-copy"><strong>Risk and assessor rationale</strong> {{ $finding->justification ?: 'See validated severity and recorded evidence.' }}</p>
                    <p class="advisory-copy"><strong>Remediation</strong> {{ $finding->remediation ?: 'Awaiting assessor guidance.' }}</p>
                </div>
            @empty
                <p>No findings have been confirmed by an assessor.</p>
            @endforelse
        </section>

        <section>
            <h3>Verification audit</h3>
            @forelse($findings as $finding)
                <p><strong>{{ $finding->title }}</strong> · {{ $finding->status }}</p>
                @if($finding->verificationHistories->isNotEmpty())
                    <ul>
                        @foreach($finding->verificationHistories as $decision)
                            <li>{{ $decision->created_at->format('Y-m-d H:i T') }} · {{ $decision->assessor_name ?: 'Assessor' }} · {{ $decision->status }} ({{ $decision->severity }}){{ $decision->justification ? ' · '.$decision->justification : '' }}</li>
                        @endforeach
                    </ul>
                @endif
            @empty
                <p>No findings have been recorded.</p>
            @endforelse
        </section>

        <section>
            <h3>Limitations</h3>
            <p>Coverage depends on the approved environment, available test accounts, and recorded evidence. The assessment reflects the assets and test activities listed in this report.</p>
        </section>
    </article>
@endsection
