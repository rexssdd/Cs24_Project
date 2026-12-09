@extends('layouts.app')
@section('title','Assessment Report')
@section('heading','Assessment report')
@section('content')
<div class="report-actions"><button class="button" onclick="window.print()">Print / save PDF</button><a class="button" href="{{ route('report.csv',['target_id'=>$target?->id]) }}">Export CSV</a></div>
<article class="report-document"><header><p class="eyebrow">CoolMaster: Service and Installation System</p><h2>Security Assessment Report</h2></header>
@if($target)<section><h3>Authorization and scope</h3><dl class="detail-grid"><dt>Target</dt><dd>{{ $target->name }}</dd><dt>URL</dt><dd>{{ $target->url }}</dd><dt>Host</dt><dd>{{ $target->host }}</dd><dt>Permitted ports</dt><dd>{{ $target->permitted_ports ?: 'Not specified' }}</dd><dt>Authorization</dt><dd>{{ $target->authorization_ref }}</dd><dt>Module boundaries</dt><dd>{{ $target->module_boundaries }}</dd></dl></section>@endif
<section><h3>Methodology</h3><p>Scope definition, reconnaissance, controlled scanning, security assessment, AI-assisted analysis, human verification, risk assessment, and report generation. AI recommendations are advisory and have not replaced assessor judgment.</p></section>
<section><h3>Findings</h3>@forelse($findings as $finding)<div class="report-finding"><h4>{{ $finding->title }} <span class="badge">{{ $finding->severity }}</span></h4><p><b>Status:</b> {{ $finding->status }} | <b>Component:</b> {{ $finding->affected_component }} | <b>Source:</b> {{ $finding->source }}</p><p><b>Evidence:</b> {{ $finding->evidence }}</p><p><b>Assessor justification:</b> {{ $finding->justification ?: 'Not recorded' }}</p><p><b>Remediation:</b> {{ $finding->remediation ?: 'Not recorded' }}</p></div>@empty<p>No findings are available for this report.</p>@endforelse</section>
<section><h3>Limitations</h3><p>Results depend on the available CoolMaster build, approved test accounts, laboratory access, and tool coverage. Only synthetic data and authorized non-destructive testing should be used.</p></section>
</article>
@endsection
