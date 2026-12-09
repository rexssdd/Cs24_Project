<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="csrf-token" content="{{ csrf_token() }}">
  <title>@yield('title', 'CoolMaster Assessment')</title>
  @vite(['resources/css/app.css', 'resources/js/app.js'])
</head>
<body>
  <aside class="sidebar">
    <div class="brand">
      <span class="brand-mark">CM</span>
      <div><strong>CoolMaster</strong><small>Security Assessment</small></div>
    </div>
    <nav>
      <a class="{{ request()->routeIs('dashboard') ? 'active' : '' }}" href="{{ route('dashboard') }}">Dashboard</a>
      <a class="{{ request()->routeIs('targets.*') ? 'active' : '' }}" href="{{ route('targets.index') }}">Targets & scope</a>
      <a class="{{ request()->routeIs('findings.*') ? 'active' : '' }}" href="{{ route('findings.index') }}">Findings</a>
      <a class="{{ request()->routeIs('imports.*') ? 'active' : '' }}" href="{{ route('imports.index') }}">Import results</a>
      <a class="{{ request()->routeIs('report.*') ? 'active' : '' }}" href="{{ route('report.index') }}">Assessment report</a>
      <a class="{{ request()->routeIs('documentation') ? 'active' : '' }}" href="{{ route('documentation') }}">Documentation</a>
    </nav>
  </aside>
  <main>
    <header class="topbar">
      <div><p class="eyebrow">Authorized laboratory assessment</p><h1>@yield('heading')</h1></div>
      <form method="post" action="{{ route('logout') }}">@csrf<button class="authorization" type="submit"><span></span> Authorized testing</button></form>
    </header>
    <div class="content">
      @if(session('success'))<div class="alert success">{{ session('success') }}</div>@endif
      @if($errors->any())<div class="alert error">{{ $errors->first() }}</div>@endif
      @yield('content')
    </div>
  </main>
</body>
</html>
