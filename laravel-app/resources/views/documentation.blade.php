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
            <p>The connection check records reachability and HTTP status. The OWASP passive scan reviews security headers and cookie attributes. Each sends one HEAD request to the registered URL and port. In local development, choose a loopback port from the registration form’s local demo presets.</p>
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
