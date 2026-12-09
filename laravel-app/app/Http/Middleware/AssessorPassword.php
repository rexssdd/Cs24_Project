<?php

namespace App\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

class AssessorPassword
{
    /**
     * Handle an incoming request.
     *
     * @param  Closure(Request): (Response)  $next
     */
    public function handle(Request $request, Closure $next): Response
    {
        $password = config('app.assessor_password');
        if (! $password) {
            return $next($request);
        }
        if (! $request->session()->get('assessor_authenticated')) {
            return redirect()->route('login');
        }

        return $next($request);
    }
}
