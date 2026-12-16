@extends('layouts.app')
@section('title', 'Website Scans')
@section('heading', 'Website scans & scope')
@section('content')
    <section class="scan-banner" aria-labelledby="scan-heading">
        <div>
            <h2 id="scan-heading">Scan a registered website</h2>
            <p>Check the registered endpoint, review its page response, or test explicitly permitted TCP ports.</p>
        </div>
        <button class="button primary" id="open-registration" type="button" aria-haspopup="dialog" aria-controls="register-target">Register a target</button>
    </section>

    <div>
        <section class="panel" aria-labelledby="registered-targets">
            <h2 id="registered-targets">Registered targets</h2>
            @forelse($targets as $target)
                @php
                    $lastScan = $target->sessions->first();
                    $lastConnection = $target->connectionChecks->first();
                    $result = $lastScan?->scan_result;
                    $connection = $lastConnection?->scan_result;
                    $lastPortCheck = $target->portChecks->first();
                    $portCheckResult = $lastPortCheck?->scan_result;
                    $visibleAlerts = $scanFindings->get($target->id, []);
                    $visiblePortAlerts = $portFindings->get($target->id, []);
                    $savedAlertCount = count($lastScan?->alertIds() ?? []);
                    $scopeInputIsCurrent = (string) session('scan_target_id') === (string) $target->id;
                    $scopeErrors = $errors->getBag('scopeUpdate');
                    $isZapScan = $lastScan?->name === \App\Models\AssessmentSession::ZAP_BASELINE_NAME;
                @endphp
                <article class="scan-target" id="target-{{ $target->id }}">
                    <header class="scan-target-header">
                        <div>
                            <h3>{{ $target->name }}</h3>
                            <p>{{ $target->url }}</p>
                        </div>
                        @if($target->is_demo)
                            <span class="badge">Demo</span>
                        @elseif($lastConnection || $lastScan || $lastPortCheck)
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
                        @elseif(parse_url($target->url, PHP_URL_SCHEME) !== 'https' && ! $target->isLocalHttpDemo())
                            <p>Live scans require HTTPS or a preconfigured local demo port.</p>
                        @elseif(! $target->permitsUrl($target->url))
                            <p>The registered URL is outside the approved scan scope.</p>
                        @else
                            <form method="post" action="{{ route('targets.passive-assessment', $target) }}" data-busy-label="Checking connection and preparing interpretation…">
                                @csrf
                                <input type="hidden" name="check" value="connection">
                                <button class="button" type="submit">Run connection check</button>
                            </form>
                            <form method="post" action="{{ route('targets.passive-assessment', $target) }}" data-busy-label="Starting ZAP Baseline crawl…">
                                @csrf
                                <input type="hidden" name="check" value="zap">
                                <button class="button primary" type="submit">Run OWASP</button>
                            </form>
                            <form method="post" action="{{ route('targets.passive-assessment', $target) }}" data-busy-label="Checking explicitly permitted TCP ports…">
                                @csrf
                                <input type="hidden" name="check" value="ports">
                                <button class="button" type="submit">Run Nmap-style port check</button>
                            </form>
                        @endif
                        <a class="button" href="{{ route('findings.index', ['target_id' => $target->id]) }}">View all alerts ({{ $target->findings_count }})</a>
                    </div>

                    @if($lastConnection || $lastScan)
                        <section class="scan-results" aria-label="Latest results for {{ $target->name }}">
                            @if($lastConnection)
                                <p>Connection observed <time datetime="{{ $lastConnection->created_at->toAtomString() }}">{{ $lastConnection->created_at->format('M j, Y · H:i T') }}</time></p>
                                <div class="table-wrap">
                                    <table>
                                        <caption>{{ $connection && parse_url($connection['url'], PHP_URL_SCHEME) === 'http' ? 'HTTP' : 'HTTPS' }} connection results</caption>
                                        <tbody>
                                            @if($connection)
                                                <tr><th scope="row">Endpoint</th><td>{{ $connection['url'] }}</td></tr>
                                                <tr><th scope="row">Port</th><td>{{ $connection['port'] }}/TCP</td></tr>
                                                <tr><th scope="row">Response</th><td>HTTP {{ $connection['http_status'] }} @if(isset($connection['http_version'])) (HTTP/{{ $connection['http_version'] }}) @endif</td></tr>
                                                @if(isset($connection['method']))
                                                    <tr><th scope="row">Request method</th><td>{{ $connection['method'] }}</td></tr>
                                                @endif
                                                @if(isset($connection['first_byte_ms']))
                                                    <tr><th scope="row">Time to first byte</th><td>{{ $connection['first_byte_ms'] }} ms</td></tr>
                                                @endif
                                                <tr><th scope="row">TLS certificate</th><td>{{ parse_url($connection['url'], PHP_URL_SCHEME) === 'https' ? 'Verified' : 'Plain HTTP' }}</td></tr>
                                                @if($connection['redirect_received'] ?? false)
                                                    <tr><th scope="row">Redirect</th><td>Received. The check stopped at the registered URL.</td></tr>
                                                @endif
                                            @else
                                                <tr><th scope="row">Recorded result</th><td>{{ $lastConnection->evidence }}</td></tr>
                                            @endif
                                            @if(isset($connection['connection_advisory']))
                                                <tr>
                                                    <th scope="row">Connection interpretation</th>
                                                    <td>{{ $connection['connection_advisory']['interpretation'] }} <span class="badge">{{ $connection['connection_advisory']['provider'] }}</span></td>
                                                </tr>
                                            @endif
                                        </tbody>
                                    </table>
                                </div>
                            @endif
                            @if($lastScan)
                                <p>
                                    @if($lastScan->status === 'In Progress')
                                        ZAP Baseline scan in progress
                                    @elseif($lastScan->status === 'Failed')
                                        Latest ZAP Baseline scan failed
                                    @else
                                        {{ $lastScan->id === $scanRunId ? 'Scan just completed' : 'Latest completed scan' }}
                                    @endif
                                    <time datetime="{{ $lastScan->created_at->toAtomString() }}">{{ $lastScan->created_at->format('M j, Y · H:i T') }}</time>
                                </p>
                                @if($isZapScan && $lastScan->status === 'In Progress')
                                    <p data-zap-poll-url="{{ route('targets.zap-status', [$target, $lastScan]) }}" aria-live="polite">
                                        ZAP Baseline is {{ $result['progress'] ?? 0 }}% complete ({{ $result['stage'] ?? 'starting' }}).
                                    </p>
                                @endif
                            @endif
                            @if($result)
                                @if($isZapScan && $lastScan->status === 'Completed')
                                    <p>ZAP Baseline collected {{ $result['alert_count'] ?? 0 }} in-scope passive alert(s). Active scan rules were not run.</p>
                                    @if($result['alert_limit_reached'] ?? false)
                                        <p class="alert error" role="status">The imported results reached the 1,000-alert limit and may be incomplete.</p>
                                    @endif
                                @elseif(isset($result['method']))
                                    <div class="table-wrap">
                                        <table>
                                            <caption>{{ parse_url($result['url'], PHP_URL_SCHEME) === 'http' ? 'HTTP' : 'HTTPS' }} passive scan results</caption>
                                            <tbody>
                                                <tr><th scope="row">Endpoint</th><td>{{ $result['url'] }}</td></tr>
                                                <tr><th scope="row">Port</th><td>{{ $result['port'] }}/TCP</td></tr>
                                                <tr><th scope="row">Response</th><td>{{ $result['method'] }} · HTTP {{ $result['http_status'] }} @if(isset($result['http_version'])) (HTTP/{{ $result['http_version'] }}) @endif</td></tr>
                                                @if($result['redirect_received'] ?? false)
                                                    <tr><th scope="row">Redirect</th><td>Received. The scan stopped at the registered URL.</td></tr>
                                                @endif
                                            </tbody>
                                        </table>
                                    </div>
                                @endif
                                @if(isset($result['cookie_outcome']))
                                    <p>{{ $result['cookie_outcome'] }}</p>
                                @endif
                                @if(isset($result['html_outcome']))
                                    <p>{{ $result['html_outcome'] }}</p>
                                @endif
                                @if($isZapScan && $lastScan->status === 'Failed')
                                    <p class="alert error" role="alert">{{ $result['error'] ?? $lastScan->evidence }}</p>
                                @endif
                            @endif
                            <div class="table-wrap">
                                <table>
                                    <caption>{{ $isZapScan ? 'OWASP ZAP Baseline passive alerts' : 'Legacy one-response passive check alerts (not ZAP)' }} · {{ count($visibleAlerts) }} saved for this run</caption>
                                    <thead>
                                        <tr><th scope="col">Alert</th><th scope="col">Severity</th><th scope="col">Review source</th><th scope="col">Verification</th></tr>
                                    </thead>
                                    <tbody>
                                        @forelse($visibleAlerts as $finding)
                                            <tr>
                                                <td><a href="{{ route('findings.show', $finding) }}">{{ $finding->title }}</a><br><small>{{ $finding->source }}</small></td>
                                                <td><span class="badge severity-{{ strtolower($finding->severity) }}">{{ $finding->severity }}</span></td>
                                                <td>{{ $finding->ai_advisory['provider'] ?? 'No saved review' }}</td>
                                                <td><span class="badge status-{{ Str::slug($finding->status) }}">{{ $finding->status }}</span></td>
                                            </tr>
                                        @empty
                                            <tr><td colspan="4">
                                                @if($savedAlertCount > 0)
                                                    This scan links to {{ $savedAlertCount }} alerts that are unavailable. Check the target’s saved alerts above.
                                                @elseif($lastScan?->status === 'In Progress')
                                                    ZAP Baseline is still crawling the approved scope. Alerts will appear when passive processing finishes.
                                                @elseif($lastScan?->status === 'Failed')
                                                    The ZAP Baseline scan failed; review the error above before retrying.
                                                @elseif($isZapScan && $lastScan?->status === 'Completed')
                                                    ZAP Baseline reported no in-scope passive alerts.
                                                @elseif($result)
                                                    This one-response check observed none of its listed conditions; it did not run ZAP and does not establish that the site is secure.
                                                @else
                                                    Select Run OWASP to check for alerts.
                                                @endif
                                            </td></tr>
                                        @endforelse
                                    </tbody>
                                </table>
                            </div>
                            @if(count($visibleAlerts) > 0 && $savedAlertCount > count($visibleAlerts))
                                <p>Some saved alert links from this run are unavailable.</p>
                            @endif
                            @if($lastScan && ! $isZapScan)
                                <p>This legacy scan sampled one response. Use Run OWASP to start a ZAP Baseline worker scan.</p>
                            @endif
                        </section>
                    @endif

                    @if($lastPortCheck)
                        <section class="scan-results" aria-label="Approved port check for {{ $target->name }}">
                            <p>Approved-port check completed <time datetime="{{ $lastPortCheck->created_at->toAtomString() }}">{{ $lastPortCheck->created_at->format('M j, Y · H:i T') }}</time></p>
                            <p>{{ $lastPortCheck->evidence }} Only the registered, explicitly permitted ports were checked. This is a bounded TCP connect check, not a full Nmap scan.</p>
                            <div class="table-wrap">
                                <table>
                                    <caption>Permitted TCP port observations</caption>
                                    <thead><tr><th scope="col">Port</th><th scope="col">State</th><th scope="col">Service hint</th><th scope="col">Elapsed</th></tr></thead>
                                    <tbody>
                                        @foreach($portCheckResult['ports'] ?? [] as $portResult)
                                            <tr>
                                                <td>{{ $portResult['port'] }}/TCP</td>
                                                <td>{{ ucfirst($portResult['state']) }}</td>
                                                <td>{{ $portResult['service_hint'] ?? 'Not identified' }}</td>
                                                <td>{{ $portResult['elapsed_ms'] }} ms</td>
                                            </tr>
                                        @endforeach
                                    </tbody>
                                </table>
                            </div>
                            @if(count($visiblePortAlerts) > 0)
                                <h4>Potential sensitive-service exposure · {{ count($visiblePortAlerts) }} for this run</h4>
                                <ul>
                                    @foreach($visiblePortAlerts as $finding)
                                        <li><a href="{{ route('findings.show', $finding) }}">{{ $finding->title }}</a> — {{ $finding->severity }}, {{ $finding->status }}</li>
                                    @endforeach
                                </ul>
                            @else
                                <p>No sensitive service ports were observed open among the explicitly permitted ports.</p>
                            @endif
                        </section>
                    @endif

                    <details class="scan-scope" @if($scopeInputIsCurrent && $scopeErrors->any()) open @endif>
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
                        @if(! $target->is_demo)
                            @if($scopeInputIsCurrent && $scopeErrors->any())
                                <div class="alert error" role="alert">
                                    <ul>
                                        @foreach($scopeErrors->all() as $message)
                                            <li>{{ $message }}</li>
                                        @endforeach
                                    </ul>
                                </div>
                            @endif
                            <form method="post" action="{{ route('targets.scope', $target) }}">
                                @csrf
                                <h3>Update approved scan scope</h3>
                                <p>Only add ports covered by your written authorization. Updating the list requires current authorization and owner-approval references.</p>
                                <label>Permitted TCP ports
                                    <input name="permitted_ports" value="{{ $scopeInputIsCurrent ? old('permitted_ports', $target->permitted_ports) : $target->permitted_ports }}" required>
                                </label>
                                <label>Authorization reference
                                    <input name="authorization_ref" value="{{ $scopeInputIsCurrent ? old('authorization_ref', $target->authorization_ref) : $target->authorization_ref }}" required>
                                </label>
                                <label>Owner or instructor approval
                                    <input name="owner_approval_ref" value="{{ $scopeInputIsCurrent ? old('owner_approval_ref', $target->owner_approval_ref) : $target->owner_approval_ref }}" required>
                                </label>
                                <button class="button" type="submit">Update approved scope</button>
                            </form>
                        @endif
                    </details>
                </article>
            @empty
                <div class="empty">Register an authorized target to run your first check.</div>
            @endforelse
        </section>

    </div>

    @php($registrationErrors = $errors->getBag('targetRegistration'))
    <dialog class="panel registration-modal" id="register-target" aria-labelledby="registration-heading" @if($registrationErrors->any()) data-open-on-load @endif>
        <header class="panel-head">
            <h2 id="registration-heading">Register an authorized target</h2>
            <button class="button" type="button" data-close-registration>Close</button>
        </header>
        @if($registrationErrors->any())
            <div class="alert error" role="alert" tabindex="-1" autofocus>
                <ul>
                    @foreach($registrationErrors->all() as $message)
                        <li>{{ $message }}</li>
                    @endforeach
                </ul>
            </div>
        @endif
        <form method="post" action="{{ route('targets.store') }}">
            @csrf
            <label>Target name<input name="name" value="{{ old('name') }}" required @unless($registrationErrors->any()) autofocus @endunless></label>
            @if(app()->environment('local'))
                <fieldset class="local-port-presets">
                    <legend>Local demo ports</legend>
                    <div class="scan-actions">
                        @foreach(\App\Models\Target::LOCAL_DEMO_PORTS as $port)
                            <button class="button" type="button" data-demo-port="{{ $port }}" aria-label="Use local port {{ $port }}">{{ $port }}</button>
                        @endforeach
                    </div>
                    <small>Choose the port your demo website is already running on.</small>
                </fieldset>
            @endif
            <label>Authorized URL<input name="url" type="url" value="{{ old('url') }}" placeholder="https://example.com/" required></label>
            <label>Permitted ports<input name="permitted_ports" value="{{ old('permitted_ports') }}" placeholder="443" aria-describedby="port-help"></label>
            <small id="port-help">Leave blank to use the URL’s port. The approved-port check tests only this list (maximum 16 ports); list only ports covered by your authorization.</small>
            <label>Authorization reference<input name="authorization_ref" value="{{ old('authorization_ref') }}" required></label>
            <label>Owner or instructor approval<input name="owner_approval_ref" value="{{ old('owner_approval_ref') }}" required></label>
            <label>Approved modules<textarea name="module_boundaries" rows="3" required>{{ old('module_boundaries') }}</textarea></label>
            <label>Scope exclusions<textarea name="scope_exclusions" rows="3" aria-describedby="exclusions-help">{{ old('scope_exclusions') }}</textarea></label>
            <small id="exclusions-help">Enter each excluded path or URL on its own line.</small>
            <label>Assessment notes<textarea name="assessment_notes" rows="2">{{ old('assessment_notes') }}</textarea></label>
            <button class="button primary" type="submit">Register target</button>
        </form>
    </dialog>
@endsection
