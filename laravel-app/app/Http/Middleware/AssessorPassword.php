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
            if (config('app.env') === 'production') {
                abort(503, 'Assessor access is not configured.');
            }

            return $next($request);
        }
        if (! $request->session()->get('assessor_authenticated')) {
            return redirect()->route('login');
        }

        return $next($request);
    }
}
