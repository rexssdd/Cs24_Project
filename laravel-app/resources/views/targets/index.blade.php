@extends('layouts.app')
@section('title', 'Targets and Scope')
@section('heading', 'Targets and scope')
@section('content')
<section class="grid-two">
  <article class="panel form-panel"><p class="eyebrow">Registration</p><h2>Register authorized target</h2>
    <form method="post" action="{{ route('targets.store') }}">@csrf
      <label>Target name<input name="name" value="{{ old('name') }}" placeholder="CoolMaster local laboratory" required></label>
      <label>Authorized URL<input name="url" type="url" value="{{ old('url') }}" placeholder="https://coolmaster.local" required></label>
      <label>Permitted ports<input name="permitted_ports" value="{{ old('permitted_ports') }}" placeholder="80, 443"></label>
      <label>Authorization reference<input name="authorization_ref" value="{{ old('authorization_ref') }}" placeholder="Signed approval or instructor authorization" required></label>
      <label>Owner or instructor approval<input name="owner_approval_ref" value="{{ old('owner_approval_ref') }}" placeholder="Owner/instructor approval reference" required></label>
      <label>Approved modules<textarea name="module_boundaries" rows="4" placeholder="Booking, owner/manager login, inventory, customer records, reports" required>{{ old('module_boundaries') }}</textarea></label>
      <label>Scope exclusions<textarea name="scope_exclusions" rows="3" placeholder="/admin&#10;Production customer records">{{ old('scope_exclusions') }}</textarea></label>
      <small>Enter each excluded path or URL on its own line. Use the same field to record other testing boundaries.</small>
      <label>Assessment notes<textarea name="assessment_notes" rows="3" placeholder="Synthetic accounts and authorized laboratory constraints">{{ old('assessment_notes') }}</textarea></label>
      <button class="button primary" type="submit">Register target</button>
    </form>
  </article>
  <article class="panel"><p class="eyebrow">Registered assets</p><h2>Scope records</h2>
    @forelse($targets as $target)<div class="scope-card"><div><strong>{{ $target->name }}</strong><span class="badge status-confirmed">Registered</span>    </div><small>{{ $target->url }}</small><p><b>Ports:</b> {{ $target->permitted_ports ?: 'None' }}</p><p><b>Authorization:</b> {{ $target->authorization_ref }}</p><p><b>Owner approval:</b> {{ $target->owner_approval_ref ?: 'Not recorded' }}</p><p><b>Boundaries:</b> {{ $target->module_boundaries }}</p><p><b>Exclusions:</b> {{ $target->scope_exclusions ?: 'None recorded' }}</p><p><b>Notes:</b> {{ $target->assessment_notes ?: 'None' }}</p>
      @if($target->is_demo)
        <small>Synthetic demonstration target</small>
      @else
      <form method="post" action="{{ route('targets.passive-assessment', $target) }}" class="scope-assessment-form">@csrf
        <button class="button primary" type="submit">Assess website (passive)</button>
        <small>One HTTPS HEAD request to the registered URL. Reviews response headers and cookie flags only; no crawling, login attempts, payloads, or exploitation. Observations require human review.</small>
      </form>
      @endif
    </div>@empty<div class="empty">No scope records found.</div>@endforelse
  </article>
</section>
@endsection
