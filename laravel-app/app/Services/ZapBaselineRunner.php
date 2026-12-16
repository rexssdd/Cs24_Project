<?php

namespace App\Services;

use App\Models\Target;
use Illuminate\Support\Str;
use JsonException;
use RuntimeException;
use Symfony\Component\Process\Exception\ProcessTimedOutException;
use Symfony\Component\Process\Process;

class ZapBaselineRunner
{
    private const COMMAND_TIMEOUT_SECONDS = 780;

    private const PROCESS_TIMEOUT_SECONDS = 805;

    /** @param list<string> $exclusionRegexes
     * @return array<string, mixed>
     */
    public function scan(Target $target, string $scopeRegex, array $exclusionRegexes): array
    {
        $script = '/zap/zap-baseline.py';
        $workDirectory = '/zap/wrk';
        if (! is_file($script) || ! is_dir($workDirectory) || ! is_writable($workDirectory)) {
            throw new RuntimeException('The ZAP Baseline runtime is unavailable or its work directory is not writable.');
        }

        $prefix = 'zap-baseline-'.str_replace('-', '', (string) Str::uuid());
        $contextFile = $prefix.'.context';
        $reportFile = $prefix.'.json';
        $contextPath = $workDirectory.'/'.$contextFile;
        $reportPath = $workDirectory.'/'.$reportFile;

        try {
            if (file_put_contents($contextPath, $this->contextXml($prefix, $scopeRegex, $exclusionRegexes)) === false) {
                throw new RuntimeException('Could not create the scoped ZAP Baseline context file.');
            }

            $process = new Process([
                'timeout',
                '--signal=TERM',
                '--kill-after=20s',
                self::COMMAND_TIMEOUT_SECONDS.'s',
                'python3',
                $script,
                '-t',
                $target->url,
                '-m',
                '2',
                '-T',
                '5',
                '-n',
                $contextFile,
                '-J',
                $reportFile,
                '-I',
                '-s',
                '-z',
                '-silent -config spider.maxChildren=80',
            ], $workDirectory, ['HOME' => '/tmp/zap-home', 'IS_CONTAINERIZED' => 'true'], null, self::PROCESS_TIMEOUT_SECONDS);

            try {
                $process->run();
            } catch (ProcessTimedOutException $exception) {
                throw new RuntimeException('ZAP Baseline exceeded its 13-minute process limit.', previous: $exception);
            }

            if (in_array($process->getExitCode(), [124, 137], true)) {
                throw new RuntimeException('ZAP Baseline exceeded its 13-minute process limit.');
            }

            if (! in_array($process->getExitCode(), [0, 1, 2], true)) {
                throw new RuntimeException('ZAP Baseline exited with an error. Check the worker logs for scanner details.');
            }

            $reportContents = @file_get_contents($reportPath);
            if (! is_string($reportContents)) {
                throw new RuntimeException('ZAP Baseline did not produce its JSON report.');
            }

            try {
                $report = json_decode($reportContents, true, 512, JSON_THROW_ON_ERROR);
            } catch (JsonException $exception) {
                throw new RuntimeException('ZAP Baseline produced malformed JSON.', previous: $exception);
            }

            if (! is_array($report)) {
                throw new RuntimeException('ZAP Baseline produced an invalid JSON report.');
            }

            return $report;
        } finally {
            $contextRemoved = ! is_file($contextPath) || unlink($contextPath);
            $reportRemoved = ! is_file($reportPath) || unlink($reportPath);
            if (! $contextRemoved || ! $reportRemoved) {
                throw new RuntimeException('Could not remove the temporary ZAP Baseline files.');
            }
        }
    }

    /** @param list<string> $exclusionRegexes */
    private function contextXml(string $name, string $scopeRegex, array $exclusionRegexes): string
    {
        $escape = static fn (string $value): string => htmlspecialchars($value, ENT_XML1 | ENT_QUOTES, 'UTF-8');
        $exclusions = implode('', array_map(
            static fn (string $regex): string => '<excregexes>'.$escape($regex).'</excregexes>',
            $exclusionRegexes,
        ));

        return '<?xml version="1.0" encoding="UTF-8"?>'
            .'<configuration><context>'
            .'<name>'.$escape($name).'</name><desc>Registered authorized target scope</desc><inscope>true</inscope>'
            .'<incregexes>'.$escape($scopeRegex).'</incregexes>'
            .$exclusions.'</context></configuration>';
    }
}
