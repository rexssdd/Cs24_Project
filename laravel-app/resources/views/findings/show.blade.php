@extends('layouts.app')
@section('title', 'Alert Review')
@section('heading', 'Alert review')
@section('content')
    @php
        $isScanAlert = $finding->source === \App\Services\PassiveHttpAssessmentService::FINDING_SOURCE;
    @endphp
    <div class="scan-actions">
        <a class="back-link" href="{{ route('findings.index') }}">&#8592; Back to alerts</a>
        @if($isScanAlert)
            <a class="back-link" href="{{ route('targets.index') }}#target-{{ $finding->target_id }}">Back to website scan</a>
        @endif
    </div>
    <div class="grid-two detail-layout">
        <div class="finding-evidence-column">
            <article class="panel">
                <div class="panel-head">
                    <div><p class="eyebrow">{{ $finding->source }} observation</p><h2>{{ $finding->title }}</h2></div>
                    <span class="badge severity-{{ strtolower($finding->severity) }}">{{ $finding->severity }}</span>
                </div>
                <dl class="detail-grid">
                    <dt>Target</dt><dd>{{ $finding->target->name }}{{ $finding->target->is_demo ? ' (demo)' : '' }}</dd>
                    <dt>Affected asset</dt><dd>{{ $finding->affected_url ?: $finding->affected_component }}</dd>
                    <dt>Category</dt><dd>{{ $finding->category }}</dd>
                    <dt>Status</dt><dd>{{ $finding->status }}</dd>
                </dl>
                <h3>Recorded evidence</h3>
                <pre class="advisory-copy">{{ $finding->evidence }}</pre>
                @if($finding->reproduction_notes)<h3>Observation notes</h3><p class="advisory-copy">{{ $finding->reproduction_notes }}</p>@endif
            </article>

            <article class="panel advisory-panel" id="advisory">
                <div class="panel-head">
                    <h2>{{ $isScanAlert ? 'Automatic alert review' : 'Finding advisory' }}</h2>
                    <span class="badge">{{ $finding->ai_advisory['provider'] ?? ($finding->ai_interpretation ? 'Saved guidance' : 'Awaiting review') }}</span>
                </div>
                @if($finding->ai_advisory)
                    <h3>Interpretation</h3><p class="advisory-copy">{{ $finding->ai_advisory['interpretation'] }}</p>
                    <h3>Suggested remediation</h3><p class="advisory-copy">{{ $finding->ai_advisory['remediation'] }}</p>
                    <h3>Suggested verification</h3><p class="advisory-copy">{{ $finding->ai_advisory['validation'] }}</p>
                    <p><small>Suggested severity · {{ $finding->ai_advisory['severity'] }}</small></p>
                @elseif($finding->ai_interpretation)
                    <p class="advisory-copy">{{ $finding->ai_interpretation }}</p>
                    <p><small>Saved guidance</small></p>
                @endif
                @if(! $isScanAlert && $finding->target->hasRecordedAuthorization())
                    <form method="post" data-advisory-form action="{{ route('findings.advisory', $finding) }}">
                        @csrf
                        <label>Reviewed evidence excerpt
                            <textarea name="evidence_excerpt" rows="3" maxlength="2000" required aria-describedby="excerpt-help">{{ old('evidence_excerpt') }}</textarea>
                        </label>
                        @if($zapExcerpt !== null)
                            <div><button class="button" type="button" data-zap-excerpt="{{ $zapExcerpt }}">Draft excerpt from ZAP</button></div>
                        @endif
                        <small id="excerpt-help">Describe the observed behavior or configuration. Use synthetic values and remove credentials, identifiers, and confidential details.</small>
                        <label class="check-label"><input type="checkbox" name="approved_excerpt" value="1" required> This excerpt is approved for the configured AI provider.</label>
                        <button class="button primary" type="submit">{{ $finding->ai_advisory ? 'Analyze a new excerpt' : 'Analyze evidence' }}</button>
                    </form>
                @endif
            </article>
        </div>

        <article class="panel">
            <h2>Assessor verification</h2>
            <p>Record your notes and decide the alert’s status and final severity. Confirmed alerts appear in the final report.</p>
            @php
                $advisory = $finding->ai_advisory ?? [];
            @endphp
            @if(isset($advisory['category']) || isset($advisory['decision_rationale']) || isset($advisory['report_remediation']))
                <section class="ai-box" aria-labelledby="assessor-suggestions">
                    <h3 id="assessor-suggestions">AI suggestions for verification</h3>
                    @isset($advisory['category'])
                        <h4>Suggested assessment category</h4>
                        <p>{{ $advisory['category'] }}</p>
                    @endisset
                    @isset($advisory['decision_rationale'])
                        <h4>Suggested risk and decision rationale</h4>
                        <p class="advisory-copy">{{ $advisory['decision_rationale'] }}</p>
                    @endisset
                    @isset($advisory['report_remediation'])
                        <h4>Suggested remediation for the report</h4>
                        <p class="advisory-copy">{{ $advisory['report_remediation'] }}</p>
                    @endisset
                </section>
            @endif
            <form method="post" action="{{ route('findings.update', $finding) }}" class="verify-form">
                @csrf @method('PUT')
                <label>Verification status
                    <select name="status">
                        @foreach(['Needs Review', 'Confirmed', 'Rejected'] as $status)
                            <option @selected(old('status', $finding->status) === $status)>{{ $status }}</option>
                        @endforeach
                    </select>
                </label>
                <label>Validated severity
                    <select name="severity">
                        @foreach(\App\Models\Finding::SEVERITIES as $severity)
                            <option @selected(old('severity', $finding->severity) === $severity)>{{ $severity }}</option>
                        @endforeach
                    </select>
                </label>
                <label>Assessment category
                    <select name="category">
                        @foreach(array_unique([$finding->category, ...\App\Models\Finding::CATEGORIES]) as $category)
                            <option @selected(old('category', $finding->category) === $category)>{{ $category }}</option>
                        @endforeach
                    </select>
                </label>
                <label>Assessor name or identifier<input name="assessor_name" value="{{ old('assessor_name', $finding->assessor_name) }}" maxlength="150"></label>
                <label>Assessor notes and decision rationale<textarea name="justification" rows="4">{{ old('justification', $finding->justification) }}</textarea></label>
                <label>Remediation for the report<textarea name="remediation" rows="4">{{ old('remediation', $finding->remediation) }}</textarea></label>
                <button class="button primary" type="submit">Save verification</button>
            </form>

            <h3>Verification history</h3>
            @forelse($finding->verificationHistories as $history)
                <div class="ai-box">
                    <strong>{{ $history->status }}</strong>
                    <small>{{ $history->assessor_name ?: 'Assessor' }} · {{ $history->created_at->diffForHumans() }}</small>
                    <p>{{ $history->previous_status }} / {{ $history->previous_severity }} → {{ $history->status }} / {{ $history->severity }}</p>
                    @if($history->justification)<p>{{ $history->justification }}</p>@endif
                </div>
            @empty
                <p>No verification decisions recorded.</p>
            @endforelse
        </article>
    </div>
@endsection
