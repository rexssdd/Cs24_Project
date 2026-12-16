@extends('layouts.app')
@section('title', 'Website Scans')
@section('heading', 'Website scans & scope')
@section('content')
    <section class="scan-banner" aria-labelledby="scan-heading">
        <div>
            <h2 id="scan-heading">Scan a registered website</h2>
            <p>One HTTPS request checks the registered port, response security headers, and any cookies set by that response.</p>
        </div>
        <a class="button" href="#register-target">Register a target</a>
    </section>

    <div class="grid-two scan-workspace">
        <section class="panel" aria-labelledby="registered-targets">
            <h2 id="registered-targets">Registered targets</h2>
            @forelse($targets as $target)
                @php($lastScan = $target->sessions->first())
                <article class="scan-target" id="target-{{ $target->id }}">
                    <header class="scan-target-header">
                        <div>
                            <h3>{{ $target->name }}</h3>
                            <p>{{ $target->url }}</p>
                        </div>
                        @if($target->is_demo)
                            <span class="badge">Demo</span>
                        @elseif($lastScan)
                            <span class="badge status-confirmed">Scan recorded</span>
                        @endif
                    </header>

                    @if(session('scan_target_id') === $target->id)
                        @if(session('success'))
                            <div class="alert success" role="status">{{ session('success') }}</div>
                        @elseif($errors->has('assessment'))
                            <div class="alert error" role="alert">{{ $errors->first('assessment') }}</div>
                        @endif
                    @endif

                    <div class="scan-actions">
                        @if($target->is_demo)
                            <p>Synthetic demonstration target</p>
                        @elseif(! $target->hasRecordedAuthorization())
                            <p>Live scans require an active target with recorded approval.</p>
                        @elseif(parse_url($target->url, PHP_URL_SCHEME) !== 'https')
                            <p>Live scans require a registered HTTPS URL.</p>
                        @elseif(! $target->permitsUrl($target->url))
                            <p>The registered URL is outside the approved scan scope.</p>
                        @else
                            <form method="post" action="{{ route('targets.passive-assessment', $target) }}" data-busy-label="Scanning website…">
                                @csrf
                                <button class="button primary" type="submit">Run website scan</button>
                            </form>
                        @endif
                        <a class="button" href="{{ route('findings.index', ['target_id' => $target->id]) }}">View findings</a>
                    </div>

                    @if($lastScan)
                        @php($result = $lastScan->scan_result)
                        <section class="scan-results" aria-label="Latest results for {{ $target->name }}">
                            <p>Latest completed scan <time datetime="{{ $lastScan->created_at->toAtomString() }}">{{ $lastScan->created_at->format('M j, Y · H:i T') }}</time></p>
                            <div class="table-wrap">
                                <table>
                                    <caption>HTTPS connection results</caption>
                                    <tbody>
                                        @if($result)
                                            <tr><th scope="row">Endpoint</th><td>{{ $result['url'] }}</td></tr>
                                            <tr><th scope="row">Port</th><td>{{ $result['port'] }}/TCP</td></tr>
                                            <tr><th scope="row">Response</th><td>HTTP {{ $result['http_status'] }}</td></tr>
                                            <tr><th scope="row">TLS certificate</th><td>Verified</td></tr>
                                        @else
                                            <tr><th scope="row">Recorded result</th><td>{{ $lastScan->evidence }}</td></tr>
                                        @endif
                                    </tbody>
                                </table>
                            </div>
                            @if($result)
                                <p>{{ $result['cookie_outcome'] }}</p>
                            @endif
                            <div class="table-wrap">
                                <table>
                                    <caption>OWASP-aligned passive alerts</caption>
                                    <thead>
                                        <tr><th scope="col">Alert</th><th scope="col">Severity</th><th scope="col">Verification</th></tr>
                                    </thead>
                                    <tbody>
                                        @forelse($scanFindings->get($target->id, []) as $finding)
                                            <tr>
                                                <td><a href="{{ route('findings.show', $finding) }}">{{ $finding->title }}</a></td>
                                                <td><span class="badge severity-{{ strtolower($finding->severity) }}">{{ $finding->severity }}</span></td>
                                                <td><span class="badge status-{{ Str::slug($finding->status) }}">{{ $finding->status }}</span></td>
                                            </tr>
                                        @empty
                                            <tr><td colspan="3">{{ $result ? 'No passive alerts were found in this response.' : 'Run another scan to list its individual alerts here.' }}</td></tr>
                                        @endforelse
                                    </tbody>
                                </table>
                            </div>
                        </section>
                    @endif

                    <details class="scan-scope">
                        <summary>Scope details</summary>
                        <dl>
                            <dt>Permitted ports</dt><dd>{{ $target->permitted_ports ?: 'None' }}</dd>
                            <dt>Authorization</dt><dd>{{ $target->authorization_ref }}</dd>
                            <dt>Owner approval</dt><dd>{{ $target->owner_approval_ref ?: 'Pending' }}</dd>
                            <dt>Approved modules</dt><dd>{{ $target->module_boundaries }}</dd>
                            <dt>Exclusions</dt><dd>{{ $target->scope_exclusions ?: 'None recorded' }}</dd>
                            @if($target->assessment_notes)
                                <dt>Notes</dt><dd>{{ $target->assessment_notes }}</dd>
                            @endif
                        </dl>
                    </details>
                </article>
            @empty
                <div class="empty">Register an authorized public HTTPS target to run your first scan.</div>
            @endforelse
        </section>

        <section class="panel form-panel" id="register-target" aria-labelledby="registration-heading">
            <h2 id="registration-heading">Register an authorized target</h2>
            <form method="post" action="{{ route('targets.store') }}">
                @csrf
                <label>Target name<input name="name" value="{{ old('name') }}" required></label>
                <label>Authorized URL<input name="url" type="url" value="{{ old('url') }}" placeholder="https://example.com/" required></label>
                <label>Permitted ports<input name="permitted_ports" value="{{ old('permitted_ports') }}" placeholder="443" aria-describedby="port-help"></label>
                <small id="port-help">Leave blank to use the URL’s port.</small>
                <label>Authorization reference<input name="authorization_ref" value="{{ old('authorization_ref') }}" required></label>
                <label>Owner or instructor approval<input name="owner_approval_ref" value="{{ old('owner_approval_ref') }}" required></label>
                <label>Approved modules<textarea name="module_boundaries" rows="3" required>{{ old('module_boundaries') }}</textarea></label>
                <label>Scope exclusions<textarea name="scope_exclusions" rows="3" aria-describedby="exclusions-help">{{ old('scope_exclusions') }}</textarea></label>
                <small id="exclusions-help">Enter each excluded path or URL on its own line.</small>
                <label>Assessment notes<textarea name="assessment_notes" rows="2">{{ old('assessment_notes') }}</textarea></label>
                <button class="button primary" type="submit">Register target</button>
            </form>
        </section>
    </div>
@endsection
