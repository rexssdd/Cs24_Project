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
                <li>Define scope and record written authorization.</li>
                <li>Register only approved host, URL, ports, and modules.</li>
                <li>Import or execute approved Nmap/ZAP evidence.</li>
                <li>Use AI for advisory interpretations and remediation drafts.</li>
                <li>Review evidence and confirm, reject, or defer each finding.</li>
                <li>Generate a report with limitations and assessor notes.</li>
            </ol>
        </section>
        <section>
            <h3>Framework references</h3>
            <p>OWASP WSTG, OWASP Top 10, and NIST SP 800-115 guide the process. They do not prove a specific CoolMaster
                vulnerability.</p>
        </section>
        <section>
            <h3>Data protection</h3>
            <p>Credentials, cookies, tokens, email addresses, and common phone numbers are redacted before storage or
                external AI requests.</p>
        </section>
    </article>
@endsection
