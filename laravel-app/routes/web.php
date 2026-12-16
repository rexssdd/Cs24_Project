<?php

use App\Http\Controllers\AssessmentAdvisoryController;
use App\Http\Controllers\DashboardController;
use App\Http\Controllers\FindingController;
use App\Http\Controllers\PassiveAssessmentController;
use App\Http\Controllers\ReportController;
use App\Http\Controllers\TargetController;
use App\Models\Finding;
use App\Models\Target;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Route;

Route::get('/login', function () {
    return view('login');
})->name('login');

Route::post('/login', function (Request $request) {
    $password = config('app.assessor_password');
    if ($password && hash_equals((string) $password, (string) $request->input('password'))) {
        $request->session()->put('assessor_authenticated', true);

        return redirect()->route('dashboard');
    }

    return back()->withErrors(['password' => 'Invalid access password.']);
});

Route::post('/logout', function (Request $request) {
    $request->session()->forget('assessor_authenticated');

    return redirect()->route('login');
})->name('logout');

Route::middleware('assessor.password')->group(function () {
    Route::get('/', DashboardController::class)->name('dashboard');
    Route::resource('targets', TargetController::class)->only(['index', 'store']);
    Route::post('targets/{target}/scope', [TargetController::class, 'updateScope'])
        ->middleware('throttle:5,1')
        ->name('targets.scope');
    Route::get('targets/{target}/passive-assessment', [PassiveAssessmentController::class, 'redirectToTarget']);
    Route::post('targets/{target}/passive-assessment', [PassiveAssessmentController::class, 'store'])
        ->middleware('throttle:5,1')
        ->name('targets.passive-assessment');
    Route::get('targets/{target}/zap-baseline/{run}', [PassiveAssessmentController::class, 'zapStatus'])
        ->middleware('throttle:30,1')
        ->name('targets.zap-status');
    Route::resource('findings', FindingController::class)->only(['index', 'show', 'update']);
    Route::get('report', [ReportController::class, 'index'])->name('report.index');
    Route::get('report.csv', [ReportController::class, 'csv'])->name('report.csv');
    Route::get('documentation', fn () => view('documentation'))->name('documentation');
    Route::post('sessions', [DashboardController::class, 'storeSession'])->name('sessions.store');
    Route::post('ai/draft', [FindingController::class, 'draft'])->middleware('throttle:8,1')->name('ai.draft');
    Route::post('findings/{finding}/advisory', [AssessmentAdvisoryController::class, 'analyze'])->middleware('throttle:8,1')->name('findings.advisory');
    Route::post('targets/{target}/advisory', [AssessmentAdvisoryController::class, 'summarize'])->middleware('throttle:8,1')->name('report.advisory');
    Route::post('targets/{target}/advisory/approve', [AssessmentAdvisoryController::class, 'approve'])->name('report.advisory.approve');
});

Route::get('/api/status', function () {
    return response()->json([
        'status' => 'ok',
        'targets' => Target::count(),
        'findings' => Finding::count(),
    ]);
})->middleware('assessor.password');
