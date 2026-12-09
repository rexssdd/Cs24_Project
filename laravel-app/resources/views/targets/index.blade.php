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
      <label>Approved modules<textarea name="module_boundaries" rows="4" placeholder="Booking, owner/manager login, inventory, customer records, reports" required>{{ old('module_boundaries') }}</textarea></label>
      <button class="button primary" type="submit">Register target</button>
    </form>
  </article>
  <article class="panel"><p class="eyebrow">Registered assets</p><h2>Scope records</h2>
    @forelse($targets as $target)<div class="scope-card"><div><strong>{{ $target->name }}</strong><span class="badge status-confirmed">Registered</span></div><small>{{ $target->url }}</small><p><b>Ports:</b> {{ $target->permitted_ports ?: 'None' }}</p><p><b>Authorization:</b> {{ $target->authorization_ref }}</p><p><b>Boundaries:</b> {{ $target->module_boundaries }}</p>
      <form method="post" action="{{ route('targets.passive-assessment', $target) }}" class="scope-assessment-form">@csrf
        <button class="button primary" type="submit">Run passive HTTPS check</button>
        <small>Single in-scope request; no crawling or attack payloads.</small>
      </form>
    </div>@empty<div class="empty">No scope records found.</div>@endforelse
  </article>
</section>
@endsection
