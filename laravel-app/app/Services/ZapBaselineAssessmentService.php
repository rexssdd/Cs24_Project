<?php

namespace App\Services;

use App\Models\AssessmentSession;
use App\Models\Finding;
use App\Models\Target;
use Illuminate\Http\Client\ConnectionException;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;
use RuntimeException;
use Symfony\Component\HttpFoundation\IpUtils;

class ZapBaselineAssessmentService
{
    private const MAX_CHILDREN_PER_NODE = 80;

    private const MAX_ALERTS = 1000;

    public function __construct(private DataSanitizer $sanitizer) {}

    public function start(Target $target): AssessmentSession
    {
        $this->assertTargetScope($target);
        $this->apiConfig();
        $this->expireStaleScan();

        if (AssessmentSession::query()
            ->where('name', AssessmentSession::ZAP_BASELINE_NAME)
            ->where('status', 'In Progress')
            ->exists()) {
            throw new RuntimeException('Another ZAP Baseline crawl is in progress. Wait for it to finish before starting another.');
        }

        $contextName = "coolmaster-target-{$target->id}-".str_replace('-', '', (string) str()->uuid());
        $this->api('core/action/newSession', [
            'name' => 'coolmaster-'.now()->format('YmdHis').'-'.$target->id,
            'overwrite' => 'true',
        ]);
        $context = $this->api('context/action/newContext', ['contextName' => $contextName]);
        $contextId = $context['contextId'] ?? null;
        if (! is_string($contextId) || $contextId === '') {
            throw new RuntimeException('ZAP did not return a scan context.');
        }

        $this->api('context/action/includeInContext', [
            'contextName' => $contextName,
            'regex' => $this->scopeRegex($target),
        ]);
        foreach ($this->exclusionRegexes($target) as $regex) {
            $this->api('context/action/excludeFromContext', [
                'contextName' => $contextName,
                'regex' => $regex,
            ]);
        }

        $this->api('spider/action/setOptionMaxDuration', ['Integer' => 2]);
        $scan = $this->api('spider/action/scan', [
            'url' => $target->url,
            'maxChildren' => self::MAX_CHILDREN_PER_NODE,
            'recurse' => 'true',
            'contextName' => $contextName,
            'subtreeOnly' => 'true',
        ]);
        $scanId = $scan['scan'] ?? null;
        if (! is_string($scanId) || $scanId === '') {
            throw new RuntimeException('ZAP did not return a spider scan identifier.');
        }

        return $target->sessions()->create([
            'name' => AssessmentSession::ZAP_BASELINE_NAME,
            'methodology' => 'ZAP Baseline traditional spider with a two-minute limit and a maximum of 80 children per node, followed by passive scan rules only. The ZAP context is restricted to the approved origin, path, and exclusions. Active scan rules are not run.',
            'status' => 'In Progress',
            'category' => 'Security Configuration',
            'evidence' => 'ZAP Baseline crawl started for the registered URL.',
            'scan_result' => [
                'scanner' => 'OWASP ZAP Baseline',
                'url' => $target->url,
                'stage' => 'spider',
                'progress' => 0,
                'context_name' => $contextName,
                'spider_scan_id' => $scanId,
                'finding_ids' => [],
            ],
        ]);
    }

    /** @return array{status: string, progress: int, stage: string, error: ?string} */
    public function refresh(Target $target, AssessmentSession $session): array
    {
        $result = $session->scan_result ?? [];
        if ($session->status !== 'In Progress') {
            return $this->statusResult($session);
        }

        if ($session->created_at->lt(now()->subMinutes(15))) {
            return $this->fail($session, 'The ZAP Baseline crawl exceeded its 15-minute limit.');
        }

        try {
            $spiderStatus = $this->api('spider/view/status', [
                'scanId' => $result['spider_scan_id'] ?? '',
            ]);
            $spiderProgress = filter_var($spiderStatus['status'] ?? null, FILTER_VALIDATE_INT);
            if ($spiderProgress === false || $spiderProgress < 0 || $spiderProgress > 100) {
                throw new RuntimeException('ZAP returned an invalid spider progress value.');
            }

            if ($spiderProgress < 100) {
                $result['stage'] = 'spider';
                $result['progress'] = min(90, (int) floor($spiderProgress * 0.9));
                $session->forceFill(['scan_result' => $result])->save();

                return $this->statusResult($session->fresh());
            }

            $result['stage'] = 'passive';
            $pending = $this->api('pscan/view/recordsToScan');
            $recordsToScan = filter_var($pending['recordsToScan'] ?? null, FILTER_VALIDATE_INT);
            if ($recordsToScan === false || $recordsToScan < 0) {
                throw new RuntimeException('ZAP returned an invalid passive-scan queue value.');
            }

            if ($recordsToScan > 0) {
                $result['progress'] = 95;
                $session->forceFill(['scan_result' => $result])->save();

                return $this->statusResult($session->fresh());
            }

            $alerts = $this->fetchAlerts($target);

            return DB::transaction(function () use ($target, $session, $alerts): array {
                $locked = AssessmentSession::query()->whereKey($session->id)->lockForUpdate()->firstOrFail();
                if ($locked->status !== 'In Progress') {
                    return $this->statusResult($locked);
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

                return $this->statusResult($locked);
            }, attempts: 3);
        } catch (RuntimeException $exception) {
            return $this->fail($session, $exception->getMessage());
        }
    }

    /** @return array{status: string, progress: int, stage: string, error: ?string} */
    private function statusResult(AssessmentSession $session): array
    {
        $result = $session->scan_result ?? [];

        return [
            'status' => $session->status,
            'progress' => (int) ($result['progress'] ?? 0),
            'stage' => (string) ($result['stage'] ?? 'spider'),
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

    /** @return array{string, string} */
    private function apiConfig(): array
    {
        $url = trim((string) config('services.zap.api_url'));
        $key = trim((string) config('services.zap.api_key'));

        if ($url === '') {
            throw new RuntimeException('ZAP_API_URL is missing from this Laravel service\'s runtime environment.');
        }
        if ($key === '') {
            throw new RuntimeException('ZAP_API_KEY is missing from this Laravel service\'s runtime environment.');
        }

        $parts = parse_url($url);
        if (! is_array($parts)
            || ! in_array($parts['scheme'] ?? '', ['http', 'https'], true)
            || ! isset($parts['host'])
            || isset($parts['user'])
            || isset($parts['pass'])
            || isset($parts['query'])
            || isset($parts['fragment'])) {
            throw new RuntimeException('ZAP_API_URL must be a valid base URL without credentials, query, or fragment.');
        }

        if ($parts['scheme'] !== 'https' && ! $this->isPrivateApiHost($parts['host'])) {
            throw new RuntimeException('The ZAP API must use HTTPS unless it is on a private host.');
        }

        return [rtrim($url, '/'), $key];
    }

    private function isPrivateApiHost(string $host): bool
    {
        if (filter_var($host, FILTER_VALIDATE_IP)) {
            return ! filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE);
        }

        return ! str_contains($host, '.') || str_ends_with($host, '.internal') || str_ends_with($host, '.local');
    }

    private function api(string $operation, array $parameters = []): array
    {
        [$url, $key] = $this->apiConfig();
        try {
            $response = Http::acceptJson()
                ->withHeaders(['X-ZAP-API-Key' => $key])
                ->withOptions(['allow_redirects' => false, 'proxy' => ''])
                ->connectTimeout(3)
                ->timeout(10)
                ->get("{$url}/JSON/{$operation}/", $parameters);
        } catch (ConnectionException $exception) {
            throw new RuntimeException('Could not connect to the configured private ZAP API service.', previous: $exception);
        }

        $body = $response->json();
        if (! $response->successful() || ! is_array($body)) {
            throw new RuntimeException('The ZAP API returned an unsuccessful or invalid response.');
        }
        if (isset($body['code'], $body['message'])) {
            throw new RuntimeException('ZAP API error: '.$this->sanitizer->redact((string) $body['message']));
        }

        return $body;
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

    /** @return list<array<string, mixed>> */
    private function fetchAlerts(Target $target): array
    {
        $parts = parse_url($target->url);
        $host = trim($parts['host'], '[]');
        $port = $parts['port'] ?? 443;
        $baseUrl = 'https://'.$this->formatHost($host).($port === 443 ? '' : ':'.$port);
        $alerts = [];
        $start = 0;
        $pageSize = 100;

        while ($start < self::MAX_ALERTS) {
            $response = $this->api('core/view/alerts', [
                'baseurl' => $baseUrl,
                'start' => $start,
                'count' => min($pageSize, self::MAX_ALERTS - $start),
            ]);
            $batch = $response['alerts'] ?? null;
            if (! is_array($batch)) {
                throw new RuntimeException('ZAP returned an invalid alert report.');
            }

            foreach ($batch as $alert) {
                if (! is_array($alert)
                    || ! is_string($alert['name'] ?? null)
                    || trim($alert['name']) === '') {
                    continue;
                }

                $instances = $alert['instances'] ?? [];
                if (is_array($instances) && $instances !== []) {
                    foreach ($instances as $instance) {
                        $alertInstance = is_array($instance) ? [...$alert, ...$instance] : [];
                        if (is_string($alertInstance['url'] ?? null) && $target->permitsUrl($alertInstance['url'])) {
                            $alerts[] = $alertInstance;
                            if (count($alerts) >= self::MAX_ALERTS) {
                                break;
                            }
                        }
                    }
                } elseif (is_string($alert['url'] ?? null) && $target->permitsUrl($alert['url'])) {
                    $alerts[] = $alert;
                }

                if (count($alerts) >= self::MAX_ALERTS) {
                    break;
                }
            }

            if (count($alerts) >= self::MAX_ALERTS) {
                break;
            }

            $received = count($batch);
            if ($received < $pageSize) {
                break;
            }
            $start += $received;
        }

        return $alerts;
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
            ->where('created_at', '<', now()->subMinutes(15))
            ->get();

        foreach ($stale as $session) {
            $this->fail($session, 'The ZAP Baseline crawl exceeded its 15-minute limit.');
        }
    }
}
