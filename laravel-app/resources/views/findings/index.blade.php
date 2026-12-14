@extends('layouts.app')
@section('title','Findings')
@section('heading','Findings')
@section('content')
<section class="grid-two">
  <article class="panel form-panel"><p class="eyebrow">Manual observation</p><h2>Add candidate finding</h2>
  @if($targets->isEmpty())<div class="empty">Register an authorized target before creating findings.</div>
  @else
  <form method="post" action="{{ route('findings.store') }}" id="finding-form">@csrf
    <label>Target<select name="target_id" required>@foreach($targets as $target)<option value="{{ $target->id }}" @selected($target->id === request()->integer('target_id'))>{{ $target->name }}</option>@endforeach</select></label>
    <label>Finding title<input name="title" required></label><label>Affected component<input name="affected_component" required></label>
    <label>Category<select name="category">@foreach(\App\Models\Finding::CATEGORIES as $category)<option>{{ $category }}</option>@endforeach</select></label>
    <label>Severity<select name="severity"><option>Informational</option><option>Low</option><option selected>Medium</option><option>High</option><option>Critical</option></select></label>
    <label>Sanitized evidence<textarea name="evidence" rows="4" required></textarea></label><label>Reproduction notes<textarea name="reproduction_notes" rows="3"></textarea></label><label>Remediation<textarea name="remediation" rows="3"></textarea></label>
    <small>Save the finding to review its evidence and request an AI advisory.</small>
    <button class="button primary" type="submit">Save finding</button>
  </form>@endif
  </article>
  <article class="panel"><p class="eyebrow">Review queue</p><h2>Candidate findings</h2>
    <form method="get" action="{{ route('findings.index') }}" class="filter-row">
      @if(request()->integer('target_id'))<input type="hidden" name="target_id" value="{{ request()->integer('target_id') }}">@endif
      <label>Severity<select name="severity"><option value="">All</option>@foreach(['Informational','Low','Medium','High','Critical'] as $severity)<option @selected(request('severity') === $severity)>{{ $severity }}</option>@endforeach</select></label>
      <label>Status<select name="status"><option value="">All</option>@foreach(['Confirmed','Rejected','Needs Review'] as $status)<option @selected(request('status') === $status)>{{ $status }}</option>@endforeach</select></label>
      <label>Source<select name="source"><option value="">All</option>@foreach(['Manual','ZAP','Nmap','Passive HTTP'] as $source)<option @selected(request('source') === $source)>{{ $source }}</option>@endforeach</select></label>
      <button class="button" type="submit">Filter</button>
    </form>
    @forelse($findings as $finding)<a class="finding-row" href="{{ route('findings.show',$finding) }}"><div><strong>{{ $finding->title }}</strong><small>{{ $finding->target->name }} - {{ $finding->affected_component }}</small></div><div><span class="badge severity-{{ strtolower($finding->severity) }}">{{ $finding->severity }}</span><span class="badge status-{{ Str::slug($finding->status) }}">{{ $finding->status }}</span></div></a>@empty<div class="empty">No findings yet.</div>@endforelse
  </article>
</section>
@endsection
