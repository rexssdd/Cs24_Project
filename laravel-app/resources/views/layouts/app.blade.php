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
  <a class="skip-link" href="#main-content">Skip to content</a>
  <aside class="sidebar">
    <a class="brand" href="{{ route('dashboard') }}">
      <span class="brand-mark">CM</span>
      <span><strong>CoolMaster</strong><small>Assessment workspace</small></span>
    </a>
    <nav aria-label="Assessment workspace">
      @foreach([
        ['dashboard', 'dashboard', 'Overview'],
        ['targets.*', 'targets.index', 'Website scans & scope'],
        ['findings.*', 'findings.index', 'Alerts & verification'],
        ['report.*', 'report.index', 'Report & summary'],
        ['documentation', 'documentation', 'Methodology'],
      ] as [$pattern, $routeName, $label])
        <a @if(request()->routeIs($pattern)) class="active" aria-current="page" @endif href="{{ route($routeName) }}">{{ $label }}</a>
      @endforeach
    </nav>
  </aside>
  <main id="main-content">
    <header class="topbar">
      <h1>@yield('heading')</h1>
      <form method="post" action="{{ route('logout') }}">@csrf<button class="button sign-out" type="submit">Sign out</button></form>
    </header>
    <div class="content">
      @unless(request()->routeIs('targets.index') && session()->has('scan_target_id'))
        @if(session('success'))<div class="alert success" role="status">{{ session('success') }}</div>@endif
        @if($errors->any())<div class="alert error" role="alert">{{ $errors->first() }}</div>@endif
      @endunless
      @yield('content')
    </div>
  </main>
</body>
</html>
