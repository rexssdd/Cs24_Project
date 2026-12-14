@extends('layouts.app')
@section('title','Import Results')
@section('heading','Import assessment results')
@section('content')
<article class="panel form-panel import-panel"><p class="eyebrow">Evidence ingestion</p><h2>Import Nmap or ZAP output</h2>
@if($targets->isEmpty())<div class="empty">Register a target before importing tool results.</div>
@else<form method="post" action="{{ route('imports.store') }}" enctype="multipart/form-data">@csrf
  <label>Target<select name="target_id" required>@foreach($targets as $target)<option value="{{ $target->id }}">{{ $target->name }}</option>@endforeach</select></label>
  <label>Tool<select name="source"><option value="ZAP">OWASP ZAP JSON</option><option value="Nmap">Nmap normal output (.txt)</option></select></label>
  <label>Category for this export<select name="category"><option value="">Assign during review</option>@foreach(\App\Models\Finding::CATEGORIES as $category)<option @selected(old('category') === $category)>{{ $category }}</option>@endforeach</select></label>
  <small>Use exports from the registered target. Imports check host, port, and URL scope and keep selected evidence local.</small>
  <label>Export file<input type="file" name="file" required></label><button class="button primary" type="submit">Import candidate findings</button>
</form>@endif
</article>
@endsection
