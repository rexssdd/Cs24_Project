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
            <p>The connection check sends HEAD to record reachability and status. Run OWASP queues the official ZAP Baseline CLI in the app’s Docker container. The queue worker shares the Render service with Apache; no separate ZAP API, API key, Desktop session, or persistent daemon service is required. The Baseline script starts a temporary ZAP process for each scan, spiders for up to two minutes, limits crawl fan-out to 80 child URLs per node, and imports up to 1,000 passive alert instances from its JSON report. The registered origin, path, and exclusions constrain the context, and imported URLs are checked against scope again. Active scan rules are not run. A scan with no alerts does not prove that the target is vulnerability-free. Scans use the same container resources as web traffic, and only one ZAP Baseline run is allowed at a time. The Nmap-style port check makes one TCP connection attempt to each explicitly permitted port (up to 16), without port ranges, service fingerprinting, or exploit probes. Potentially sensitive open ports are unverified observations. Use Scope details to update an existing target’s approved port list and provide current authorization and owner-approval references. In local development, choose a loopback port from the registration form’s local demo presets.</p>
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
