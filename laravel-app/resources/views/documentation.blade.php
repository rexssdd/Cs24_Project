@extends('layouts.app')
@section('title', 'Methodology')
@section('heading', 'Methodology and documentation')
@section('content')
    <article class="report-document">
        <header>
            <p class="eyebrow">Project framework</p>
            <h2>CoolMaster Assessment Methodology</h2>
        </header>
        <section>
            <h3>Assessment process</h3>
            <ol>
                <li>Record the approved CoolMaster URL, ports, modules, exclusions, and written authorization.</li>
                <li>Open Website scans &amp; scope and run the connection check and OWASP passive scan for the registered target.</li>
                <li>Record evidence and outcomes for at least three assessment categories. Include checks that found no issue.</li>
                <li>Open Alerts &amp; verification to see the automatically generated alert reviews.</li>
                <li>Confirm, reject, or defer each alert. Record your notes and the final severity.</li>
                <li>Generate an executive summary. Review it alongside the confirmed remediation priorities and approve it for export.</li>
                <li>Export the selected target's report with methodology, evidence, severity, recommendations, and the verification audit.</li>
            </ol>
        </section>
        <section>
            <h3>Live passive check scope</h3>
            <p>The connection check sends HEAD to record reachability and status. Run OWASP sets the dedicated ZAP instance’s Spider maximum duration to two minutes, starts a scoped traditional spider (up to 80 child URLs per node), and imports up to 1,000 passive alert instances; it does not run active scan rules. ZAP Desktop can provide the API in its normal GUI mode; daemon mode is not required. Configure it under Tools → Options → API with an API key and trusted client addresses. The Standard Mode selector is not daemon mode; do not use Attack Mode for this workflow. The API must be privately reachable from Laravel. On Render, localhost points to the Render service, not your desktop PC; use a private-network hostname or VPN-connected host. Do not expose the ZAP API publicly. The Nmap-style port check makes one TCP connection attempt to each explicitly permitted port (up to 16), without port ranges, service fingerprinting, or exploit probes. Potentially sensitive open ports are unverified observations. Use Scope details to update an existing target’s approved port list and provide current authorization and owner-approval references. In local development, choose a loopback port from the registration form’s local demo presets.</p>
        </section>
        <section>
            <h3>Framework references</h3>
            <p>OWASP WSTG, OWASP Top 10, and NIST SP 800-115 guide the methodology. Confirmations come from the recorded assessment evidence and assessor decisions.</p>
        </section>
        <section>
            <h3>Data protection</h3>
            <p>Keep technical evidence in authorized storage. Automatic reviews send predefined scan observations to the configured AI provider. Executive summaries use counts by verification status, severity, and category.</p>
        </section>
    </article>
@endsection
