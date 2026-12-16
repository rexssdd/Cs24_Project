<?php

namespace App\Services;

use App\Models\Finding;
use App\Models\Target;
use GuzzleHttp\Handler\CurlHandler;
use Illuminate\Http\Client\ConnectionException;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;
use RuntimeException;
use Symfony\Component\HttpFoundation\IpUtils;

class PassiveHttpAssessmentService
{
    public const SESSION_NAME = 'Passive HTTPS posture check';

    public const FINDING_SOURCE = 'Passive HTTP';

    public function __construct(
        private DataSanitizer $sanitizer,
        private AiAdvisoryService $ai,
    ) {}

    public function assess(Target $target): int
    {
        if (! $target->hasRecordedAuthorization()) {
            throw new RuntimeException('An active target with recorded authorization and owner or instructor approval is required.');
        }

        $parts = parse_url($target->url);
        $urlHost = $parts['host'] ?? '';
        $host = strtolower(rtrim(trim($urlHost, '[]'), '.'));
        $scheme = strtolower($parts['scheme'] ?? '');
        $port = $parts['port'] ?? ($scheme === 'https' ? 443 : 80);

        if ($scheme !== 'https' || $host === '' || isset($parts['user']) || isset($parts['pass']) || isset($parts['query']) || isset($parts['fragment'])) {
            throw new RuntimeException('The website scan requires an HTTPS URL without credentials, a query, or a fragment.');
        }

        if (! $target->matchesHost($urlHost)) {
            throw new RuntimeException('The registered URL host does not match the authorized target host.');
        }

        if (! $target->permitsPort((int) $port)) {
            throw new RuntimeException('The URL port is not listed in this target’s permitted ports.');
        }
        if ($target->is_demo || ! $target->permitsUrl($target->url)) {
            throw new RuntimeException('This URL is excluded from live assessment.');
        }

        if (! function_exists('curl_exec')) {
            throw new RuntimeException('The website scan requires the PHP cURL extension.');
        }

        $address = $this->resolvePublicAddress($host);
        $connectionHost = str_contains($address, ':') ? "[{$address}]" : $address;

        try {
            $response = Http::withOptions([
                'allow_redirects' => false,
                'verify' => true,
                'proxy' => '',
                'curl' => [
                    CURLOPT_CONNECT_TO => ["::{$connectionHost}:{$port}"],
                ],
            ])
                ->setHandler(new CurlHandler)
                ->connectTimeout(3)
                ->timeout(8)
                ->withUserAgent('CoolMaster-Authorized-Passive-Assessment/1.0')
                ->head($target->url);
        } catch (ConnectionException $exception) {
            throw new RuntimeException('Could not complete the HTTPS request to the registered target.', previous: $exception);
        }

        $headers = array_change_key_case($response->headers(), CASE_LOWER);
        $cookies = $headers['set-cookie'] ?? [];
        $issues = [
            ...$this->headerIssues($headers),
            ...$this->cookieIssues($cookies),
        ];
        $status = $response->status();
        $cookieOutcome = $cookies === []
            ? 'The response did not set cookies.'
            : 'Reviewed attributes on cookies set by the response.';
        $evidence = "HTTPS responded on port {$port} with HTTP {$status}. Candidate observations: ".count($issues).". {$cookieOutcome}";

        DB::transaction(function () use ($target, $issues, $status, $port, $cookieOutcome, $evidence): void {
            Target::query()->whereKey($target->id)->lockForUpdate()->firstOrFail();
            $findingIds = $this->recordFindings($target, $issues, $status);

            $target->sessions()->create([
                'name' => self::SESSION_NAME,
                'methodology' => "One HTTPS HEAD request to {$target->url} with certificate verification enabled. Redirects were disabled. Reviewed response security headers and available cookie attributes.",
                'status' => 'Completed',
                'category' => 'Security Configuration',
                'evidence' => $evidence,
                'scan_result' => [
                    'url' => $target->url,
                    'port' => $port,
                    'http_status' => $status,
                    'cookie_outcome' => $cookieOutcome,
                    'finding_ids' => $findingIds,
                ],
            ]);
        }, attempts: 3);

        return count($issues);
    }

    /**
     * @param  list<array{title: string, severity: string, evidence: string, remediation: string}>  $issues
     * @return list<int>
     */
    private function recordFindings(Target $target, array $issues, int $status): array
    {
        $findingIds = [];

        foreach ($issues as $issue) {
            $evidence = $this->sanitizer->redact("HTTPS HEAD returned HTTP {$status}. ".$issue['evidence']);
            $finding = Finding::firstOrNew([
                'target_id' => $target->id,
                'title' => $issue['title'],
                'source' => self::FINDING_SOURCE,
                'evidence' => $evidence,
            ]);

            if ($finding->exists) {
                $findingIds[] = $finding->id;

                continue;
            }

            $advisory = $this->ai->draft(
                $issue['title'],
                $evidence,
                'Security Configuration',
                $target->host,
                useGroq: false,
            );

            $finding->fill([
                'status' => 'Needs Review',
                'affected_component' => $target->host,
                'affected_url' => $target->url,
                'category' => 'Security Configuration',
                'severity' => $issue['severity'],
                'evidence' => $evidence,
                'ai_interpretation' => $advisory['interpretation'],
                'reproduction_notes' => 'One HTTPS HEAD request to the registered URL. Redirects were not followed; no crawling or attack payloads were used.',
                'remediation' => $advisory['remediation'] ?: $issue['remediation'],
            ]);
            $finding->save();
            $findingIds[] = $finding->id;
        }

        return $findingIds;
    }

    private function resolvePublicAddress(string $host): string
    {
        if (filter_var($host, FILTER_VALIDATE_IP)) {
            $addresses = [$host];
        } else {
            if (! filter_var($host, FILTER_VALIDATE_DOMAIN, FILTER_FLAG_HOSTNAME)) {
                throw new RuntimeException('The registered host must be a valid hostname or public IP address.');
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
            throw new RuntimeException('The registered host did not resolve to a public IP address.');
        }

        foreach (array_unique($addresses) as $address) {
            if (! filter_var($address, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)
                || IpUtils::checkIp($address, IpUtils::PRIVATE_SUBNETS)) {
                throw new RuntimeException('Private, reserved, and local network targets are not reachable by this hosted passive checker.');
            }
        }

        return $addresses[0];
    }

    private function headerIssues(array $headers): array
    {
        $issues = [];
        $csp = implode('; ', $headers['content-security-policy'] ?? []);

        if (empty($headers['content-security-policy'])) {
            $issues[] = [
                'title' => 'Missing Content-Security-Policy header',
                'severity' => 'Medium',
                'evidence' => 'The response did not include Content-Security-Policy.',
                'remediation' => 'Define a restrictive Content-Security-Policy appropriate for the application and test it before enforcement.',
            ];
        }

        if (! in_array('nosniff', array_map('strtolower', $headers['x-content-type-options'] ?? []), true)) {
            $issues[] = [
                'title' => 'Missing X-Content-Type-Options nosniff',
                'severity' => 'Low',
                'evidence' => 'The response did not include X-Content-Type-Options: nosniff.',
                'remediation' => 'Set X-Content-Type-Options: nosniff on application responses.',
            ];
        }

        $hsts = $headers['strict-transport-security'][0] ?? '';
        if (! preg_match('/(?:^|;)\s*max-age\s*=\s*("?)0*[1-9]\d*\1\s*(?:;|$)/i', $hsts)) {
            $issues[] = [
                'title' => 'Missing or ineffective HSTS header',
                'severity' => 'Low',
                'evidence' => 'The HTTPS response did not include a Strict-Transport-Security header with a positive max-age.',
                'remediation' => 'After confirming HTTPS is available across the site, configure Strict-Transport-Security with an appropriate positive max-age.',
            ];
        }

        $frameOptions = array_unique(array_map(
            static fn (string $value): string => strtolower(trim($value)),
            $headers['x-frame-options'] ?? [],
        ));
        $hasFrameProtection = (count($frameOptions) === 1 && in_array($frameOptions[0], ['deny', 'sameorigin'], true))
            || preg_match('/(?:^|;)\s*frame-ancestors\s+[^;\s]/i', $csp);
        if (! $hasFrameProtection) {
            $issues[] = [
                'title' => 'Missing clickjacking protection header',
                'severity' => 'Low',
                'evidence' => 'The response did not include a recognized X-Frame-Options value or a CSP frame-ancestors directive.',
                'remediation' => 'Set an appropriate CSP frame-ancestors policy or X-Frame-Options for pages that should not be embedded.',
            ];
        }

        if (empty($headers['referrer-policy'])) {
            $issues[] = [
                'title' => 'Missing Referrer-Policy header',
                'severity' => 'Low',
                'evidence' => 'The response did not include Referrer-Policy.',
                'remediation' => 'Set a deliberate Referrer-Policy, such as strict-origin-when-cross-origin, based on application requirements.',
            ];
        }

        return $issues;
    }

    private function cookieIssues(array $cookies): array
    {
        $issues = [];

        foreach ($cookies as $cookie) {
            $parts = array_map('trim', explode(';', $cookie));
            $cookiePair = array_shift($parts);

            if (! is_string($cookiePair) || ! str_contains($cookiePair, '=')) {
                continue;
            }

            [$cookieName] = explode('=', $cookiePair, 2);
            $attributes = array_map(
                static fn (string $attribute): string => strtolower(trim(explode('=', $attribute, 2)[0])),
                $parts,
            );

            if (! in_array('secure', $attributes, true)) {
                $issues['Missing Secure cookie attribute'] = [
                    'title' => 'Cookie missing Secure attribute',
                    'severity' => 'Low',
                    'evidence' => 'An HTTPS response set a cookie without the Secure attribute. Cookie values and names were not stored.',
                    'remediation' => 'Set the Secure attribute on cookies that should only be sent over HTTPS.',
                ];
            }

            if (! in_array('samesite', $attributes, true)) {
                $issues['Missing SameSite cookie attribute'] = [
                    'title' => 'Cookie missing SameSite attribute',
                    'severity' => 'Low',
                    'evidence' => 'An HTTPS response set a cookie without a SameSite attribute. Cookie values and names were not stored.',
                    'remediation' => 'Set an appropriate SameSite policy, such as Lax, unless the application flow requires another value.',
                ];
            }

            if (
                preg_match('/(?:session|sessid|phpsessid|jsessionid|asp\.net_sessionid|connect\.sid)/i', trim($cookieName))
                && ! in_array('httponly', $attributes, true)
            ) {
                $issues['Missing HttpOnly session cookie attribute'] = [
                    'title' => 'Session cookie missing HttpOnly attribute',
                    'severity' => 'Medium',
                    'evidence' => 'An HTTPS response set a session-like cookie without the HttpOnly attribute. Cookie values and names were not stored.',
                    'remediation' => 'Set HttpOnly on session cookies unless client-side access is explicitly required.',
                ];
            }
        }

        return array_values($issues);
    }
}
