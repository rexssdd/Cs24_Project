@extends('layouts.app')
@section('title','Finding Review')
@section('heading','Finding review')
@section('content')
<a class="back-link" href="{{ route('findings.index') }}">&#8592; Back to findings</a>
<section class="grid-two detail-layout">
  <article class="panel"><div class="panel-head"><div><p class="eyebrow">{{ $finding->source }} finding</p><h2>{{ $finding->title }}</h2></div><span class="badge severity-{{ strtolower($finding->severity) }}">{{ $finding->severity }}</span></div>
    <dl class="detail-grid"><dt>Target</dt><dd>{{ $finding->target->name }}</dd><dt>Affected component</dt><dd>{{ $finding->affected_component }}</dd><dt>Affected URL</dt><dd>{{ $finding->affected_url ?: 'Not recorded' }}</dd><dt>Category</dt><dd>{{ $finding->category }}</dd><dt>Status</dt><dd>{{ $finding->status }}</dd></dl>
    <h3>Sanitized evidence</h3><pre>{{ $finding->evidence }}</pre><h3>Reproduction notes</h3><p>{{ $finding->reproduction_notes ?: 'No reproduction notes recorded.' }}</p>
  </article>
  <article class="panel"><p class="eyebrow">Advisory analysis</p><h2>AI interpretation</h2><div class="ai-box">{{ $finding->ai_interpretation ?: 'No AI interpretation has been generated.' }}</div>
    <h3>Suggested remediation</h3><div class="ai-box">{{ $finding->remediation ?: 'No remediation suggestion has been generated.' }}<p><small>Advisory only. Validate the recommendation against the CoolMaster code and assessment scope before applying it.</small></p></div>
    <form method="post" action="{{ route('findings.update',$finding) }}" class="verify-form">@csrf @method('PUT')
      <label>Verification status<select name="status"><option @selected($finding->status==='Confirmed')>Confirmed</option><option @selected($finding->status==='Rejected')>Rejected</option><option @selected($finding->status==='Needs Review')>Needs Review</option></select></label>
      <label>Validated severity<select name="severity">@foreach(['Informational','Low','Medium','High','Critical'] as $severity)<option @selected($finding->severity=== $severity)>{{ $severity }}</option>@endforeach</select></label>
      <label>Assessor name or identifier<input name="assessor_name" value="{{ old('assessor_name', $finding->assessor_name) }}" maxlength="150"></label>
      <label>Assessor justification<textarea name="justification" rows="4">{{ $finding->justification }}</textarea></label><label>Remediation guidance<textarea name="remediation" rows="4">{{ $finding->remediation }}</textarea></label>
      <button class="button primary" type="submit">Save verification</button>
    </form>
    <h3>Verification history</h3>
    @forelse($finding->verificationHistories as $history)
      <div class="ai-box">
        <strong>{{ $history->status }}</strong>
        @if($history->assessor_name)<small> - {{ $history->assessor_name }}</small>@endif
        <small>{{ $history->created_at->diffForHumans() }}</small>
        <p>{{ $history->previous_status }} / {{ $history->previous_severity }} -> {{ $history->status }} / {{ $history->severity }}</p>
        @if($history->justification)<p>{{ $history->justification }}</p>@endif
      </div>
    @empty
      <p>No verification decisions recorded.</p>
    @endforelse
  </article>
</section>
@endsection
