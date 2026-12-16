<?php

namespace App\Services;

use App\Jobs\RunZapBaselineScan;
use App\Models\AssessmentSession;
use App\Models\Finding;
use App\Models\Target;
use Illuminate\Support\Facades\DB;
use RuntimeException;
use Symfony\Component\HttpFoundation\IpUtils;

class ZapBaselineAssessmentService
{
    private const MAX_ALERTS = 1000;

    public function __construct(
        private DataSanitizer $sanitizer,
        private ZapBaselineRunner $runner,
    ) {}

    public function start(Target $target): AssessmentSession
    {
        $this->assertTargetScope($target);
        $this->expireStaleScan();

        if (AssessmentSession::query()
            ->where('name', AssessmentSession::ZAP_BASELINE_NAME)
            ->where('status', 'In Progress')
            ->exists()) {
            throw new RuntimeException('Another ZAP Baseline crawl is in progress. Wait for it to finish before starting another.');
        }

        return DB::transaction(function () use ($target): AssessmentSession {
            $run = $target->sessions()->create([
                'name' => AssessmentSession::ZAP_BASELINE_NAME,
                'methodology' => 'ZAP Docker Baseline traditional spider with a two-minute limit and a maximum of 80 children per node, followed by passive scan rules only. The scan context is restricted to the approved origin, path, and exclusions. Active scan rules are not run.',
                'status' => 'In Progress',
                'category' => 'Security Configuration',
                'evidence' => 'ZAP Baseline scan queued for the registered URL.',
                'scan_result' => [
                    'scanner' => 'OWASP ZAP Baseline Docker',
                    'url' => $target->url,
                    'stage' => 'queued',
                    'progress' => 0,
                    'finding_ids' => [],
                ],
            ]);

            RunZapBaselineScan::dispatch($target->id, $run->id)->onQueue('zap');

            return $run;
        });
    }

    /** @return array{status: string, progress: int, stage: string, error: ?string} */
    public function refresh(AssessmentSession $session): array
    {
        if ($session->status === 'In Progress' && $session->created_at->lt(now()->subMinutes(20))) {
            $this->fail($session, 'The ZAP Baseline job exceeded its 20-minute limit.');
        }

        return $this->statusResult($session->fresh());
    }

    public function run(int $targetId, int $sessionId): void
    {
        $target = Target::query()->findOrFail($targetId);
        $session = AssessmentSession::query()
            ->whereKey($sessionId)
            ->where('target_id', $targetId)
            ->where('name', AssessmentSession::ZAP_BASELINE_NAME)
            ->firstOrFail();

        if ($session->status !== 'In Progress') {
            return;
        }

        $this->assertTargetScope($target);
        $result = $session->scan_result ?? [];
        $result['stage'] = 'scanning';
        $session->forceFill(['scan_result' => $result])->save();

        $report = $this->runner->scan(
            $target,
            $this->scopeRegex($target),
            $this->exclusionRegexes($target),
        );
        $alerts = $this->normalizeReport($target, $report);

        DB::transaction(function () use ($target, $session, $alerts): void {
            $locked = AssessmentSession::query()->whereKey($session->id)->lockForUpdate()->firstOrFail();
            if ($locked->status !== 'In Progress') {
                return;
            }

            $findingIds = $this->saveAlerts($target, $alerts);
            $result = $locked->scan_result ?? [];
            $result['stage'] = 'complete';
            $result['progress'] = 100;
            $result['alert_count'] = count($findingIds);
            $result['alert_limit_reached'] = count($alerts) >= self::MAX_ALERTS;
            $result['finding_ids'] = $findingIds;
            $locked->forceFill([
                'status' => 'Completed',
                'evidence' => 'ZAP Baseline completed with '.count($findingIds).' in-scope passive alert(s).'
                    .($result['alert_limit_reached'] ? ' The 1,000-alert import limit was reached.' : ''),
                'scan_result' => $result,
            ])->save();
        }, attempts: 3);
    }

    public function markFailed(int $sessionId, \Throwable $exception): void
    {
        $session = AssessmentSession::query()
            ->whereKey($sessionId)
            ->where('name', AssessmentSession::ZAP_BASELINE_NAME)
            ->first();

        if ($session && $session->status === 'In Progress') {
            $message = $exception instanceof RuntimeException
                ? $exception->getMessage()
                : 'The ZAP Baseline worker failed unexpectedly.';
            $this->fail($session, $message);
        }
    }

    /** @return array{status: string, progress: int, stage: string, error: ?string} */
    private function statusResult(AssessmentSession $session): array
    {
        $result = $session->scan_result ?? [];

        return [
            'status' => $session->status,
            'progress' => (int) ($result['progress'] ?? 0),
            'stage' => (string) ($result['stage'] ?? 'queued'),
            'error' => $result['error'] ?? null,
        ];
    }

    /** @return array{status: string, progress: int, stage: string, error: string} */
    private function fail(AssessmentSession $session, string $message): array
    {
        $message = mb_substr($this->sanitizer->redact($message), 0, 1000);
        $result = $session->scan_result ?? [];
        $result['stage'] = 'failed';
        $result['error'] = $message;
        $session->forceFill([
            'status' => 'Failed',
            'evidence' => 'ZAP Baseline failed: '.$message,
            'scan_result' => $result,
        ])->save();

        return $this->statusResult($session->fresh());
    }

    /** @param array<string, mixed> $report
     * @return list<array<string, mixed>>
     */
    private function normalizeReport(Target $target, array $report): array
    {
        $sites = $report['site'] ?? null;
        if (! is_array($sites) || $sites === []) {
            throw new RuntimeException('ZAP Baseline JSON report did not contain any scanned sites.');
        }
        if (isset($sites['alerts'])) {
            $sites = [$sites];
        }

        $alerts = [];
        foreach ($sites as $site) {
            if (! is_array($site)) {
                throw new RuntimeException('ZAP Baseline produced an invalid site entry in its JSON report.');
            }

            $siteAlerts = $site['alerts'] ?? [];
            if (! is_array($siteAlerts)) {
                throw new RuntimeException('ZAP Baseline produced an invalid alert list in its JSON report.');
            }

            foreach ($siteAlerts as $alert) {
                if (! is_array($alert)) {
                    throw new RuntimeException('ZAP Baseline produced an invalid alert entry in its JSON report.');
                }

                $name = $alert['alert'] ?? $alert['name'] ?? null;
                if (! is_string($name) || trim($name) === '') {
                    throw new RuntimeException('ZAP Baseline produced an alert without a name.');
                }

                $base = [
                    'name' => $name,
                    'risk' => $this->reportRisk($alert),
                    'confidence' => $this->reportConfidence($alert),
                    'description' => $alert['desc'] ?? $alert['description'] ?? '',
                    'solution' => $alert['solution'] ?? '',
                    'alertRef' => $alert['alertRef'] ?? $alert['pluginid'] ?? '',
                    'cweid' => $alert['cweid'] ?? '',
                    'wascid' => $alert['wascid'] ?? '',
                    'reference' => $alert['reference'] ?? '',
                ];
                $instances = $alert['instances'] ?? [];
                if (! is_array($instances)) {
                    throw new RuntimeException('ZAP Baseline produced an invalid alert instance list.');
                }
                if ($instances === []) {
                    $instances = [$alert];
                }

                foreach ($instances as $instance) {
                    if (! is_array($instance)) {
                        throw new RuntimeException('ZAP Baseline produced an invalid alert instance.');
                    }

                    $url = $instance['uri'] ?? $instance['url'] ?? null;
                    if (! is_string($url) || trim($url) === '') {
                        throw new RuntimeException('ZAP Baseline produced an alert instance without a URL.');
                    }
                    if (! $target->permitsUrl($url)) {
                        continue;
                    }

                    $alerts[] = [
                        ...$base,
                        'url' => $url,
                        'method' => $instance['method'] ?? '',
                        'param' => $instance['param'] ?? '',
                        'evidence' => $instance['evidence'] ?? '',
                    ];
                    if (count($alerts) >= self::MAX_ALERTS) {
                        return $alerts;
                    }
                }
            }
        }

        return $alerts;
    }

    /** @param array<string, mixed> $alert */
    private function reportRisk(array $alert): string
    {
        $riskCode = filter_var($alert['riskcode'] ?? null, FILTER_VALIDATE_INT);
        if ($riskCode !== false) {
            return match ($riskCode) {
                3 => 'High',
                2 => 'Medium',
                1 => 'Low',
                default => 'Informational',
            };
        }

        return (string) ($alert['risk'] ?? strtok((string) ($alert['riskdesc'] ?? 'Informational'), ' ('));
    }

    /** @param array<string, mixed> $alert */
    private function reportConfidence(array $alert): string
    {
        $confidence = filter_var($alert['confidence'] ?? null, FILTER_VALIDATE_INT);
        if ($confidence !== false) {
            return match ($confidence) {
                3 => 'High',
                2 => 'Medium',
                1 => 'Low',
                0 => 'False Positive',
                default => 'Unknown',
            };
        }

        return (string) ($alert['confidence'] ?? 'Unknown');
    }

    private function assertTargetScope(Target $target): void
    {
        if (! $target->hasRecordedAuthorization()) {
            throw new RuntimeException('An active target with recorded authorization and owner or instructor approval is required.');
        }

        $parts = parse_url($target->url);
        $urlHost = $parts['host'] ?? '';
        $host = strtolower(rtrim(trim($urlHost, '[]'), '.'));
        if (strtolower($parts['scheme'] ?? '') !== 'https'
            || $host === ''
            || isset($parts['user'])
            || isset($parts['pass'])
            || isset($parts['query'])
            || isset($parts['fragment'])
            || ! $target->matchesHost($urlHost)
            || $target->is_demo
            || ! $target->permitsUrl($target->url)) {
            throw new RuntimeException('ZAP Baseline requires an in-scope, authorized HTTPS target URL.');
        }

        $this->assertPublicHost($host);
    }

    private function assertPublicHost(string $host): void
    {
        if (filter_var($host, FILTER_VALIDATE_IP)) {
            $addresses = [$host];
        } else {
            if (! filter_var($host, FILTER_VALIDATE_DOMAIN, FILTER_FLAG_HOSTNAME)) {
                throw new RuntimeException('The registered target host must be a public hostname or IP address.');
            }

            $records = dns_get_record($host, DNS_A | DNS_AAAA);
            $addresses = [];
            foreach ($records ?: [] as $record) {
                if (isset($record['ip'])) {
                    $addresses[] = $record['ip'];
                }
                if (isset($record['ipv6'])) {
                    $addresses[] = $record['ipv6'];
                }
            }
        }

        if ($addresses === []) {
            throw new RuntimeException('The registered target host did not resolve to a public IP address.');
        }

        foreach (array_unique($addresses) as $address) {
            if (! filter_var($address, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)
                || IpUtils::checkIp($address, IpUtils::PRIVATE_SUBNETS)) {
                throw new RuntimeException('Private, reserved, and local network targets are not eligible for ZAP Baseline.');
            }
        }
    }

    private function scopeRegex(Target $target): string
    {
        $parts = parse_url($target->url);
        $scheme = strtolower($parts['scheme']);
        $host = trim($parts['host'], '[]');
        $port = $parts['port'] ?? 443;
        $origin = preg_quote("{$scheme}://".$this->formatHost($host), '~');
        $origin .= $port === 443 ? '(?::443)?' : ':'.preg_quote((string) $port, '~');
        $path = rtrim($parts['path'] ?? '/', '/');
        $path = $path === '' ? '' : preg_quote($path, '~');

        return '^'.$origin.$path.'(?:/.*)?(?:\?.*)?$';
    }

    /** @return list<string> */
    private function exclusionRegexes(Target $target): array
    {
        $parts = parse_url($target->url);
        $scheme = strtolower($parts['scheme']);
        $host = trim($parts['host'], '[]');
        $port = $parts['port'] ?? 443;
        $origin = preg_quote("{$scheme}://".$this->formatHost($host), '~');
        $origin .= $port === 443 ? '(?::443)?' : ':'.preg_quote((string) $port, '~');
        $exclusions = [];

        foreach (preg_split('/\R/', (string) $target->scope_exclusions) ?: [] as $rule) {
            $rule = trim($rule);
            if ($rule === '') {
                continue;
            }

            $excluded = parse_url($rule);
            if (isset($excluded['host']) && ! $target->matchesHost($excluded['host'])) {
                continue;
            }

            $path = $excluded['path'] ?? (str_starts_with($rule, '/') ? $rule : '');
            if ($path === '') {
                continue;
            }

            $path = rtrim($path, '/');
            $exclusions[] = '^'.$origin.preg_quote($path, '~').'(?:/.*)?(?:\?.*)?$';
        }

        return $exclusions;
    }

    /** @param list<array<string, mixed>> $alerts
     * @return list<int>
     */
    private function saveAlerts(Target $target, array $alerts): array
    {
        $findingIds = [];
        foreach ($alerts as $alert) {
            $title = mb_substr($this->sanitizer->redact(trim($alert['name'])), 0, 255);
            $url = mb_substr($this->sanitizer->redact($alert['url']), 0, 2000);
            $affectedUrl = mb_substr($url, 0, 255);
            $risk = strtolower(trim((string) ($alert['risk'] ?? 'informational')));
            $severity = match ($risk) {
                'critical' => 'Critical',
                'high' => 'High',
                'medium' => 'Medium',
                'low' => 'Low',
                default => 'Informational',
            };
            $confidence = mb_substr($this->sanitizer->redact((string) ($alert['confidence'] ?? 'Unknown')), 0, 80);
            $method = mb_substr($this->sanitizer->redact((string) ($alert['method'] ?? '')), 0, 20);
            $parameter = mb_substr($this->sanitizer->redact((string) ($alert['param'] ?? '')), 0, 255);
            $details = mb_substr($this->sanitizer->redact((string) ($alert['evidence'] ?? '')), 0, 2000);
            $description = mb_substr($this->sanitizer->redact((string) ($alert['description'] ?? '')), 0, 2000);
            $alertReference = mb_substr($this->sanitizer->redact((string) ($alert['alertRef'] ?? '')), 0, 100);
            $cweId = mb_substr($this->sanitizer->redact((string) ($alert['cweid'] ?? '')), 0, 40);
            $wascId = mb_substr($this->sanitizer->redact((string) ($alert['wascid'] ?? '')), 0, 40);
            $reference = mb_substr($this->sanitizer->redact((string) ($alert['reference'] ?? '')), 0, 2000);
            $evidence = mb_substr(trim(implode("\n", array_filter([
                "OWASP ZAP Baseline reported {$risk} risk with {$confidence} confidence.",
                "URL: {$url}",
                $method !== '' ? "Method: {$method}" : '',
                $parameter !== '' ? "Parameter: {$parameter}" : '',
                $alertReference !== '' ? "ZAP alert reference: {$alertReference}" : '',
                $cweId !== '' ? "CWE: {$cweId}" : '',
                $wascId !== '' ? "WASC: {$wascId}" : '',
                $details !== '' ? "Evidence: {$details}" : '',
                $description !== '' ? "Description: {$description}" : '',
                $reference !== '' ? "References: {$reference}" : '',
            ]))), 0, 5000);
            $solution = mb_substr($this->sanitizer->redact((string) ($alert['solution'] ?? 'Review the affected configuration and validate the observation manually.')), 0, 5000);

            $finding = Finding::query()->firstOrCreate(
                [
                    'target_id' => $target->id,
                    'title' => $title,
                    'source' => 'OWASP ZAP Baseline',
                    'affected_url' => $affectedUrl,
                    'evidence' => $evidence,
                ],
                [
                    'affected_component' => $parameter !== '' ? $parameter : $target->host,
                    'category' => 'Security Configuration',
                    'severity' => $severity,
                    'status' => 'Needs Review',
                    'ai_interpretation' => 'This is an automated ZAP Baseline observation. Confirm the affected behavior and impact before treating it as a vulnerability.',
                    'reproduction_notes' => 'Observed by ZAP Baseline passive rules during a scoped crawl; no active scan rules were run.',
                    'remediation' => $solution,
                ],
            );
            $findingIds[] = $finding->id;
        }

        return array_values(array_unique($findingIds));
    }

    private function formatHost(string $host): string
    {
        return str_contains($host, ':') ? "[{$host}]" : $host;
    }

    private function expireStaleScan(): void
    {
        $stale = AssessmentSession::query()
            ->where('name', AssessmentSession::ZAP_BASELINE_NAME)
            ->where('status', 'In Progress')
            ->where('created_at', '<', now()->subMinutes(20))
            ->get();

        foreach ($stale as $session) {
            $this->fail($session, 'The ZAP Baseline job exceeded its 20-minute limit.');
        }
    }
}
