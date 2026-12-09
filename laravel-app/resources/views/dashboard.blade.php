@extends('layouts.app')
@section('title', 'Assessment Dashboard')
@section('heading', 'Assessment dashboard')
@section('content')
    <section class="metrics">
        <article class="metric-card metric-blue">
            <div class="metric-heading"><small>Registered targets</small><span class="metric-icon"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M20 10c0 5-8 12-8 12S4 15 4 10a8 8 0 1 1 16 0Z"/><circle cx="12" cy="10" r="2.5"/></svg></span></div>
            <strong>{{ $summary['targets'] }}</strong>
        </article>
        <article class="metric-card metric-cyan">
            <div class="metric-heading"><small>Assessment sessions</small><span class="metric-icon"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M3 12h4l3-8 4 16 3-8h4"/></svg></span></div>
            <strong>{{ $summary['sessions'] }}</strong>
        </article>
        <article class="metric-card metric-purple">
            <div class="metric-heading"><small>Candidate findings</small><span class="metric-icon"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M8 4H5a2 2 0 0 0-2 2v14h18V6a2 2 0 0 0-2-2h-3"/><path d="M9 2h6v4H9zM8 11h8M8 15h8"/></svg></span></div>
            <strong>{{ $summary['findings'] }}</strong>
        </article>
        <article class="metric-card metric-green">
            <div class="metric-heading"><small>Confirmed findings</small><span class="metric-icon"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 22s8-4 8-11V5l-8-3-8 3v6c0 7 8 11 8 11Z"/><path d="m9 12 2 2 4-4"/></svg></span></div>
            <strong>{{ $summary['confirmed'] }}</strong>
        </article>
        <article class="metric-card metric-amber">
            <div class="metric-heading"><small>Needs review</small><span class="metric-icon"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7-10-7-10-7Z"/><circle cx="12" cy="12" r="3"/></svg></span></div>
            <strong>{{ $summary['needs_review'] }}</strong>
        </article>
        <article class="metric-card metric-red">
            <div class="metric-heading"><small>Rejected findings</small><span class="metric-icon"><svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="m9 9 6 6m0-6-6 6"/></svg></span></div>
            <strong>{{ $summary['rejected'] }}</strong>
        </article>
        <article class="metric-card metric-critical">
            <div class="metric-heading"><small>Critical issues</small><span class="metric-icon"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="m10.3 3.9-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.7-3.1l-8-14a2 2 0 0 0-3.4 0Z"/><path d="M12 9v4m0 4h.01"/></svg></span></div>
            <strong>{{ $summary['critical'] }}</strong>
        </article>
        <article class="metric-card metric-high">
            <div class="metric-heading"><small>High issues</small><span class="metric-icon"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="m10.3 3.9-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.7-3.1l-8-14a2 2 0 0 0-3.4 0Z"/><path d="M12 9v4m0 4h.01"/></svg></span></div>
            <strong>{{ $summary['high'] }}</strong>
        </article>
        <article class="metric-card metric-amber">
            <div class="metric-heading"><small>Medium issues</small><span class="metric-icon"><svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M12 8v4m0 4h.01"/></svg></span></div>
            <strong>{{ $summary['medium'] }}</strong>
        </article>
        <article class="metric-card metric-green">
            <div class="metric-heading"><small>Low issues</small><span class="metric-icon"><svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="m8 12 2.5 2.5L16 9"/></svg></span></div>
            <strong>{{ $summary['low'] }}</strong>
        </article>
        <article class="metric-card metric-slate">
            <div class="metric-heading"><small>Informational</small><span class="metric-icon"><svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M12 11v5m0-8h.01"/></svg></span></div>
            <strong>{{ $summary['informational'] }}</strong>
        </article>
    </section>
    <section class="grid-two">
        <article class="panel">
            <div class="panel-head">
                <div>
                    <p class="eyebrow">Scope</p>
                    <h2>Registered targets</h2>
                </div><a class="button" href="{{ route('targets.index') }}">Add target</a>
            </div>
            @if ($targets->isEmpty())
                <div class="empty">No authorized target registered. Start by adding a scope record.</div>
            @else
                <div class="table-wrap">
                    <table>
                        <thead>
                            <tr>
                                <th>Target</th>
                                <th>Host</th>
                                <th>Ports</th>
                                <th>Authorization</th>
                            </tr>
                        </thead>
                        <tbody>
                            @foreach ($targets as $target)
                                <tr>
                                    <td><strong>{{ $target->name }}</strong></td>
                                    <td>{{ $target->host }}</td>
                                    <td>{{ $target->permitted_ports ?: 'Not set' }}</td>
                                    <td>{{ $target->authorization_ref }}</td>
                                </tr>
                            @endforeach
                        </tbody>
                    </table>
                </div>
            @endif
        </article>
        <article class="panel">
            <div class="panel-head">
                <div>
                    <p class="eyebrow">Workflow</p>
                    <h2>Assessment sessions</h2>
                </div>
            </div>
            @if ($sessions->isEmpty())
                <div class="empty">No assessment sessions recorded yet.</div>
            @else<ul class="activity">
                    @foreach ($sessions as $session)
                        <li><span class="activity-dot"></span>
                            <div><strong>{{ $session->name }}</strong><small>{{ $session->target->name }} -
                                    {{ $session->status }}</small></div>
                        </li>
                    @endforeach
                </ul>
            @endif
        </article>
    </section>
    <article class="panel">
        <div class="panel-head">
            <div>
                <p class="eyebrow">Latest evidence</p>
                <h2>Findings</h2>
            </div><a class="button" href="{{ route('findings.index') }}">Review findings</a>
        </div>
        @if ($findings->isEmpty())
            <div class="empty">No findings have been added or imported.</div>
        @else<div class="table-wrap">
                <table>
                    <thead>
                        <tr>
                            <th>Finding</th>
                            <th>Component</th>
                            <th>Severity</th>
                            <th>Status</th>
                            <th>Source</th>
                        </tr>
                    </thead>
                    <tbody>
                        @foreach ($findings as $finding)
                            <tr>
                                <td><a href="{{ route('findings.show', $finding) }}">{{ $finding->title }}</a></td>
                                <td>{{ $finding->affected_component }}</td>
                                <td><span
                                        class="badge severity-{{ strtolower($finding->severity) }}">{{ $finding->severity }}</span>
                                </td>
                                <td><span
                                        class="badge status-{{ Str::slug($finding->status) }}">{{ $finding->status }}</span>
                                </td>
                                <td>{{ $finding->source }}</td>
                            </tr>
                        @endforeach
                    </tbody>
                </table>
            </div>
        @endif
    </article>
@endsection
