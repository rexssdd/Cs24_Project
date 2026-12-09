@extends('layouts.app')
@section('title','Finding Review')
@section('heading','Finding review')
@section('content')
<a class="back-link" href="{{ route('findings.index') }}">&#8592; Back to findings</a>
<section class="grid-two detail-layout">
  <article class="panel"><div class="panel-head"><div><p class="eyebrow">{{ $finding->source }} finding</p><h2>{{ $finding->title }}</h2></div><span class="badge severity-{{ strtolower($finding->severity) }}">{{ $finding->severity }}</span></div>
    <dl class="detail-grid"><dt>Target</dt><dd>{{ $finding->target->name }}</dd><dt>Affected component</dt><dd>{{ $finding->affected_component }}</dd><dt>Category</dt><dd>{{ $finding->category }}</dd><dt>Status</dt><dd>{{ $finding->status }}</dd></dl>
    <h3>Sanitized evidence</h3><pre>{{ $finding->evidence }}</pre><h3>Reproduction notes</h3><p>{{ $finding->reproduction_notes ?: 'No reproduction notes recorded.' }}</p>
  </article>
  <article class="panel"><p class="eyebrow">Advisory analysis</p><h2>AI interpretation</h2><div class="ai-box">{{ $finding->ai_interpretation ?: 'No AI interpretation has been generated.' }}</div>
    <form method="post" action="{{ route('findings.update',$finding) }}" class="verify-form">@csrf @method('PUT')
      <label>Verification status<select name="status"><option @selected($finding->status==='Confirmed')>Confirmed</option><option @selected($finding->status==='Rejected')>Rejected</option><option @selected($finding->status==='Needs Review')>Needs Review</option></select></label>
      <label>Validated severity<select name="severity">@foreach(['Low','Medium','High','Critical'] as $severity)<option @selected($finding->severity=== $severity)>{{ $severity }}</option>@endforeach</select></label>
      <label>Assessor justification<textarea name="justification" rows="4">{{ $finding->justification }}</textarea></label><label>Remediation guidance<textarea name="remediation" rows="4">{{ $finding->remediation }}</textarea></label>
      <button class="button primary" type="submit">Save verification</button>
    </form>
  </article>
</section>
@endsection
