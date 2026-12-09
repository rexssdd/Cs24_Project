<!doctype html>
<html lang="en">

<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width,initial-scale=1">
    <title>CoolMaster Assessment - Sign in</title>@vite(['resources/css/app.css', 'resources/js/app.js'])
</head>

<body class="login-page">
    <main class="login-card">
        <div class="brand-login"><span class="brand-mark">CM</span>
            <div><strong>CoolMaster</strong><small>Security Assessment</small></div>
        </div>
        <p class="eyebrow">Authorized environment</p>
        <h1>Sign in to assess</h1>
        @if ($errors->any())
            <div class="alert error">{{ $errors->first() }}</div>
        @endif
        <form method="post" action="/login">@csrf<label>Access password<input type="password" name="password"
                    autocomplete="current-password" required autofocus></label><button class="button primary"
                type="submit">Sign in</button></form>
    </main>
</body>

</html>
