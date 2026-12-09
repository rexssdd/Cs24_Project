@extends('layouts.app')
@section('title', 'Assessment Dashboard')
@section('heading', 'Assessment dashboard')
@section('content')
    <section class="metrics">
        <article><small>Registered targets</small><strong>{{ $summary['targets'] }}</strong></article>
        <article><small>Candidate findings</small><strong>{{ $summary['findings'] }}</strong></article>
        <article><small>Confirmed findings</small><strong>{{ $summary['confirmed'] }}</strong></article>
        <article><small>Critical issues</small><strong>{{ $summary['critical'] }}</strong></article>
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
