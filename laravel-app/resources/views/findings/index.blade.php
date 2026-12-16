@extends('layouts.app')
@section('title', 'Alerts')
@section('heading', 'Security alerts')
@section('content')
    <section class="panel" aria-labelledby="alerts-heading">
        <div class="panel-head">
            <h2 id="alerts-heading">Recorded alerts</h2>
            <a class="button" href="{{ route('targets.index') }}">Open website scans</a>
        </div>
        <form method="get" action="{{ route('findings.index') }}" class="alert-filters">
            <label>Target
                <select name="target_id">
                    <option value="">All targets</option>
                    @foreach($targets as $target)
                        <option value="{{ $target->id }}" @selected($target->id === request()->integer('target_id'))>{{ $target->name }}</option>
                    @endforeach
                </select>
            </label>
            <label>Severity
                <select name="severity">
                    <option value="">All severities</option>
                    @foreach(\App\Models\Finding::SEVERITIES as $severity)
                        <option @selected(request('severity') === $severity)>{{ $severity }}</option>
                    @endforeach
                </select>
            </label>
            <label>Verification
                <select name="status">
                    <option value="">All statuses</option>
                    @foreach(['Needs Review', 'Confirmed', 'Rejected'] as $status)
                        <option @selected(request('status') === $status)>{{ $status }}</option>
                    @endforeach
                </select>
            </label>
            <label>Source
                <select name="source">
                    <option value="">All sources</option>
                    @foreach(['Passive HTTP', 'Manual', 'ZAP', 'Nmap'] as $source)
                        <option @selected(request('source') === $source)>{{ $source }}</option>
                    @endforeach
                </select>
            </label>
            <button class="button" type="submit">Filter alerts</button>
        </form>

        @if($findings->isEmpty())
            <div class="empty">No alerts match this view.</div>
        @else
            <div class="table-wrap">
                <table>
                    <thead>
                        <tr><th scope="col">Alert</th><th scope="col">Target</th><th scope="col">Severity</th><th scope="col">Review source</th><th scope="col">Verification</th></tr>
                    </thead>
                    <tbody>
                        @foreach($findings as $finding)
                            <tr>
                                <td><a href="{{ route('findings.show', $finding) }}">{{ $finding->title }}</a><br><small>{{ $finding->source }}</small></td>
                                <td>{{ $finding->target->name }}</td>
                                <td><span class="badge severity-{{ strtolower($finding->severity) }}">{{ $finding->severity }}</span></td>
                                <td>{{ $finding->ai_advisory['provider'] ?? 'No saved review' }}</td>
                                <td><span class="badge status-{{ Str::slug($finding->status) }}">{{ $finding->status }}</span></td>
                            </tr>
                        @endforeach
                    </tbody>
                </table>
            </div>
        @endif
    </section>
@endsection
