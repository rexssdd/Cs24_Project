@extends('layouts.app')
@section('title', 'Assessment Dashboard')
@section('heading', 'Assessment dashboard')
@section('content')
    <div class="assessment-context">
        <div>
            <h2>{{ $target?->name ?? 'Assessment overview' }}</h2>
            @if($target)<p>{{ $target->host }} <span aria-hidden="true">·</span> {{ $target->is_demo ? 'Synthetic demonstration' : 'Recorded assessment scope' }}</p>@endif
        </div>
        @if($targets->isNotEmpty())
            <form class="report-picker" method="get" action="{{ route('dashboard') }}">
                <label>Assessment target
                    <select name="target_id">
                        <option value="all" @selected(! $target)>All targets</option>
                        @foreach($targets as $option)
                            <option value="{{ $option->id }}" @selected($target?->id === $option->id)>{{ $option->name }}{{ $option->is_demo ? ' (demo)' : '' }}</option>
                        @endforeach
                    </select>
                </label>
                <button class="button" type="submit">View target</button>
            </form>
        @endif
    </div>

    <section class="scan-banner" aria-labelledby="website-scan-heading">
        <div>
            <h2 id="website-scan-heading">Live website scans</h2>
            <p>Check HTTPS reachability, response headers, and cookie attributes for a registered target.</p>
        </div>
        <a class="button primary" href="{{ route('targets.index') }}{{ $target ? '#target-'.$target->id : '' }}">Open website scans</a>
    </section>

    <section class="advisory-overview" aria-labelledby="advisory-heading">
        <header class="advisory-overview-header">
            <div>
                <h2 id="advisory-heading">AI advisory workspace</h2>
                <p>Connect evidence to remediation, then review the assessment for your final report.</p>
            </div>
            <span class="provider-chip">{{ filled(config('services.groq.key')) ? 'Groq configured' : 'Local guidance active' }}</span>
        </header>
        <div class="advisory-actions">
            <article class="advisory-action">
                <div>
                    <h3>Finding analysis</h3>
                    <p>Get an interpretation, remediation suggestion, and guidance for checking the evidence.</p>
                </div>
                <a class="button advisory-link" href="{{ route('findings.index', ['target_id' => $target?->id]) }}">Open findings <span aria-hidden="true">→</span></a>
            </article>
            <article class="advisory-action">
                <div>
                    <h3>Executive summary</h3>
                    <p>Summarize assessor decisions and draft a rationale for the remediation priorities.</p>
                </div>
                <a class="button advisory-link" href="{{ route('report.index', ['target_id' => $target?->id]) }}">Open report <span aria-hidden="true">→</span></a>
            </article>
        </div>
    </section>

    @if(! $target && $targets->contains('is_demo', true))
        <p class="alert demo-alert">These totals include synthetic demonstration records.</p>
    @endif

    <section class="metrics assessment-metrics" aria-label="Assessment totals">
        @foreach([
            ['Groq-analyzed findings', 'assisted', 'blue'],
            ['Assessment sessions', 'sessions', 'cyan'],
            ['Confirmed findings', 'confirmed', 'green'],
            ['Awaiting review', 'needs_review', 'amber'],
            ['Rejected findings', 'rejected', 'slate'],
        ] as [$label, $key, $style])
            <article class="metric-card metric-{{ $style }}">
                <div class="metric-heading"><small>{{ $label }}</small></div>
                <strong>{{ $summary[$key] }}</strong>
            </article>
        @endforeach
    </section>

    <div class="grid-two">
        <section class="panel">
            <div class="panel-head"><h2>Confirmed findings by severity</h2><a class="button" href="{{ route('findings.index', ['status' => 'Confirmed', 'target_id' => $target?->id]) }}">Review confirmed</a></div>
            @foreach($summary['severity'] as $severity => $count)
                <div class="risk-row">
                    <span class="badge severity-{{ strtolower($severity) }}">{{ $severity }}</span>
                    <meter min="0" max="{{ max(1, $summary['confirmed']) }}" value="{{ $count }}" aria-label="{{ $severity }} confirmed findings"></meter>
                    <strong>{{ $count }}</strong>
                </div>
            @endforeach
        </section>

        <section class="panel">
            <div class="panel-head"><h2>Assessment coverage</h2><a class="button" href="{{ route('targets.index') }}">Targets &amp; scope</a></div>
            @forelse(($target ? collect([$target]) : $targets) as $coveredTarget)
                @php($categoryCount = $coverage->get($coveredTarget->id)?->count() ?? 0)
                <div class="scope-card">
                    <div>
                        <a href="{{ route('report.index', ['target_id' => $coveredTarget->id]) }}"><strong>{{ $coveredTarget->name }}</strong></a>
                        <span class="badge">{{ $coveredTarget->is_demo ? 'Demo' : min($categoryCount, 3).'/3 categories' }}</span>
                    </div>
                    <small>{{ $coverage->get($coveredTarget->id)?->implode(' · ') ?: 'No category evidence logged yet.' }}</small>
                    @if(! $coveredTarget->is_demo)
                        <progress class="coverage-progress" value="{{ min($categoryCount, 3) }}" max="3" aria-label="Required category coverage"></progress>
                    @endif
                </div>
            @empty
                <div class="empty">Register an authorized target to begin logging evidence.</div>
            @endforelse
        </section>
    </div>

    <div class="grid-two">
        <section class="panel form-panel">
            <h2>Record a category assessment</h2>
            @if($targets->contains(fn ($target) => $target->hasRecordedAuthorization()))
                <form method="post" action="{{ route('sessions.store') }}">
                    @csrf
                    <label>Target
                        <select name="target_id" required>
                            @foreach($targets->filter(fn ($option) => $option->hasRecordedAuthorization()) as $option)
                                <option value="{{ $option->id }}" @selected((string) old('target_id', $target?->id) === (string) $option->id)>{{ $option->name }}{{ $option->is_demo ? ' (demo)' : '' }}</option>
                            @endforeach
                        </select>
                    </label>
                    <label>Category
                        <select name="category" required>
                            @foreach(\App\Models\Finding::CATEGORIES as $category)
                                <option @selected(old('category') === $category)>{{ $category }}</option>
                            @endforeach
                        </select>
                    </label>
                    <label>Activity name<input name="name" maxlength="200" required value="{{ old('name') }}"></label>
                    <label>Methodology<textarea name="methodology" rows="3" maxlength="5000" required>{{ old('methodology') }}</textarea></label>
                    <label>Outcome and evidence reference<textarea name="evidence" rows="3" maxlength="5000" required aria-describedby="coverage-help">{{ old('evidence') }}</textarea></label>
                    <small id="coverage-help">Record the observed result and a reference to a scan result, sanitized screenshot, or documented observation. Include checks that found no issue.</small>
                    <button class="button primary" type="submit">Save assessment activity</button>
                </form>
            @else
                <div class="empty">Add a target with recorded approval to log an activity.</div>
            @endif
        </section>
        <section class="panel">
            <div class="panel-head"><h2>Recent assessment activity</h2></div>
            @forelse($sessions->take(8) as $session)
                <div class="scope-card">
                    <div><strong>{{ $session->name }}</strong><small>{{ $session->created_at->toDateString() }}</small></div>
                    <small>{{ $session->target->name }} · {{ $session->category ?? $session->status }}</small>
                </div>
            @empty
                <div class="empty">No assessment activity yet.</div>
            @endforelse
        </section>
    </div>

    <section class="panel">
        <div class="panel-head"><h2>Latest findings</h2><a class="button" href="{{ route('findings.index', ['target_id' => $target?->id]) }}">Open review queue</a></div>
        @forelse($findings->take(10) as $finding)
            <a class="finding-row" href="{{ route('findings.show', $finding) }}">
                <div><strong>{{ $finding->title }}</strong><small>{{ $finding->target->name }} · {{ $finding->category }} · {{ $finding->source }}</small></div>
                <div><span class="badge severity-{{ strtolower($finding->severity) }}">{{ $finding->severity }}</span> <span class="badge status-{{ Str::slug($finding->status) }}">{{ $finding->status }}</span></div>
            </a>
        @empty
            <div class="empty">Run a website scan or record a finding to start evidence review.</div>
        @endforelse
    </section>
@endsection
