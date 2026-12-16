<?php

namespace App\Jobs;

use App\Services\ZapBaselineAssessmentService;
use Illuminate\Bus\Queueable;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Foundation\Bus\Dispatchable;
use Illuminate\Queue\InteractsWithQueue;
use Illuminate\Queue\SerializesModels;
use Throwable;

class RunZapBaselineScan implements ShouldQueue
{
    use Dispatchable, InteractsWithQueue, Queueable, SerializesModels;

    public int $tries = 1;

    public int $timeout = 810;

    public bool $failOnTimeout = true;

    public function __construct(
        public readonly int $targetId,
        public readonly int $sessionId,
    ) {}

    public function handle(ZapBaselineAssessmentService $assessment): void
    {
        $assessment->run($this->targetId, $this->sessionId);
    }

    public function failed(Throwable $exception): void
    {
        app(ZapBaselineAssessmentService::class)->markFailed($this->sessionId, $exception);
    }
}
