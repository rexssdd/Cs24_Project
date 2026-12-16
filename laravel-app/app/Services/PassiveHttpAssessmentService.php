<?php

namespace App\Services;

use App\Models\AssessmentSession;
use App\Models\Finding;
use App\Models\Target;
use Dom\HTMLDocument;
use GuzzleHttp\Handler\CurlHandler;
use GuzzleHttp\Psr7\FnStream;
use GuzzleHttp\Psr7\Uri;
use GuzzleHttp\Psr7\Utils;
use Illuminate\Http\Client\ConnectionException;
use Illuminate\Http\Client\Response;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;
use RuntimeException;
use Symfony\Component\HttpFoundation\IpUtils;

class PassiveHttpAssessmentService
{
    public const SESSION_NAME = 'Passive HTTPS posture check';

    public const LOCAL_SESSION_NAME = 'Passive HTTP demo check';

    public const PORT_FINDING_SOURCE = 'Approved TCP port check';

    public const FINDING_SOURCE = 'Passive HTTP';

    private const PAGE_SAMPLE_BYTES = 65_536;

    private const PORT_CHECK_LIMIT = 16;

    private const SENSITIVE_PORTS = [
        21 => ['FTP', 'Medium'],
        22 => ['SSH', 'Medium'],
        23 => ['Telnet', 'High'],
        25 => ['SMTP', 'Medium'],
        110 => ['POP3', 'Medium'],
        143 => ['IMAP', 'Medium'],
        445 => ['SMB', 'High'],
        1433 => ['Microsoft SQL Server', 'High'],
        1521 => ['Oracle Database', 'High'],
        2375 => ['Docker API', 'High'],
        3306 => ['MySQL', 'High'],
        3389 => ['Remote Desktop', 'High'],
        5432 => ['PostgreSQL', 'High'],
        5900 => ['VNC', 'High'],
        6379 => ['Redis', 'High'],
        9200 => ['Elasticsearch', 'High'],
        27017 => ['MongoDB', 'High'],
    ];

    public function __construct(
        private DataSanitizer $sanitizer,
        private AiAdvisoryService $ai,
        private TcpPortProbe $portProbe,
    ) {}

    public function assess(Target $target, bool $connectionOnly = false, ?string $pagePath = null): AssessmentSession
    {
        if (! $target->hasRecordedAuthorization()) {
            throw new RuntimeException('An active target with recorded authorization and owner or instructor approval is required.');
        }

        $parts = parse_url($target->url);
        $urlHost = $parts['host'] ?? '';
        $host = strtolower(rtrim(trim($urlHost, '[]'), '.'));
        $scheme = strtolower($parts['scheme'] ?? '');
        $port = $parts['port'] ?? ($scheme === 'https' ? 443 : 80);
        $isHttps = $scheme === 'https';
        $isLocalDemo = $target->isLocalHttpDemo();

        if ((! $isHttps && ! $isLocalDemo) || $host === '' || isset($parts['user']) || isset($parts['pass']) || isset($parts['query']) || isset($parts['fragment'])) {
            throw new RuntimeException('Use an HTTPS URL or a preconfigured local demo port, with no credentials, query, or fragment.');
        }

        if (! $target->matchesHost($urlHost)) {
            throw new RuntimeException('The registered URL host does not match the authorized target host.');
        }

        if (! $target->permitsPort((int) $port)) {
            throw new RuntimeException('The URL port is not listed in this target’s permitted ports.');
        }
        $url = $target->url;
        if (! $connectionOnly && filled($pagePath)) {
            if (! preg_match('~^/(?!/)[^?#\x00-\x20]*$~D', $pagePath)) {
                throw new RuntimeException('Enter an approved page path starting with a single slash, such as /app/help.');
            }

            $url = (string) (new Uri($target->url))->withPath($pagePath);
            if (strlen($url) > 255) {
                throw new RuntimeException('The resulting page URL exceeds 255 characters.');
            }
        }

        if ($target->is_demo || ! $target->permitsUrl($url)) {
            throw new RuntimeException('This URL is excluded from live assessment.');
        }

        if (! function_exists('curl_exec')) {
            throw new RuntimeException('The website scan requires the PHP cURL extension.');
        }

        $address = $isLocalDemo ? '127.0.0.1' : $this->resolvePublicAddress($host);
        $connectionHost = str_contains($address, ':') ? "[{$address}]" : $address;
        $protocol = strtoupper($scheme);
        $method = $connectionOnly ? 'HEAD' : 'GET';

        try {
            $client = Http::withOptions([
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
                ->withUserAgent('CoolMaster-Authorized-Passive-Assessment/1.0');
            $response = $connectionOnly
                ? $client->head($url)
                : $client->withOptions(['sink' => $this->pageSampleSink()])->get($url);
        } catch (ConnectionException $exception) {
            throw new RuntimeException("Could not complete the {$protocol} request to the registered target.", previous: $exception);
        }

        $headers = array_change_key_case($response->headers(), CASE_LOWER);
        $cookies = $headers['set-cookie'] ?? [];
        $pageReview = $connectionOnly ? null : $this->reviewHtml($response, $isHttps);
        $issues = $connectionOnly ? [] : [
            ...$this->headerIssues($headers, $isHttps),
            ...$this->cookieIssues($cookies, $isHttps),
            ...$pageReview['issues'],
        ];
        $status = $response->status();
        $firstByteSeconds = $response->handlerStats()['starttransfer_time'] ?? null;
        $cookieOutcome = $cookies === []
            ? 'The response did not set cookies.'
            : 'Reviewed attributes on cookies set by the response.';
        $evidence = "{$protocol} responded on port {$port} with HTTP {$status}.";
        if (! $connectionOnly) {
            $evidence .= ' Candidate observations: '.count($issues).". {$cookieOutcome} ".$pageReview['outcome'];
        }

        $methodology = "One {$protocol} {$method} request to {$url}. Redirects were disabled.";
        if ($isHttps) {
            $methodology .= ' TLS certificate verification was enabled.';
        }
        if (! $connectionOnly) {
            $methodology .= ' Reviewed response security headers, available cookie attributes, and a bounded HTML sample when present.';
        }

        $session = [
            'name' => match (true) {
                $connectionOnly => AssessmentSession::CONNECTION_CHECK_NAME,
                $isLocalDemo => self::LOCAL_SESSION_NAME,
                default => self::SESSION_NAME,
            },
            'methodology' => $methodology,
            'status' => 'Completed',
            'category' => $connectionOnly ? null : 'Security Configuration',
            'evidence' => $evidence,
            'scan_result' => [
                'url' => $url,
                'port' => $port,
                'method' => $method,
                'http_version' => $response->toPsrResponse()->getProtocolVersion(),
                'http_status' => $status,
                'first_byte_ms' => is_numeric($firstByteSeconds) ? (int) round((float) $firstByteSeconds * 1000) : null,
                'redirect_received' => in_array($status, [301, 302, 303, 307, 308], true) && filled($response->header('Location')),
                'cookie_outcome' => $connectionOnly ? null : $cookieOutcome,
                'html_outcome' => $pageReview['outcome'] ?? null,
            ],
        ];

        if ($connectionOnly) {
            $session['scan_result']['connection_advisory'] = $this->ai->interpretConnection($isHttps, $port, $status);
        }

        $reviews = $this->ai->reviewPassiveAlerts($issues, $protocol, $status);

        return DB::transaction(function () use ($target, $url, $issues, $reviews, $status, $protocol, $session): AssessmentSession {
            Target::query()->whereKey($target->id)->lockForUpdate()->firstOrFail();
            $session['scan_result']['finding_ids'] = $this->recordFindings($target, $url, $issues, $reviews, $status, $protocol);

            return $target->sessions()->create($session);
        }, attempts: 3);
    }

    public function checkApprovedPorts(Target $target): AssessmentSession
    {
        if (! $target->hasRecordedAuthorization()) {
            throw new RuntimeException('An active target with recorded authorization and owner or instructor approval is required.');
        }

        $parts = parse_url($target->url);
        $urlHost = $parts['host'] ?? '';
        $host = strtolower(rtrim(trim($urlHost, '[]'), '.'));
        $scheme = strtolower($parts['scheme'] ?? '');
        $isHttps = $scheme === 'https';
        $isLocalDemo = $target->isLocalHttpDemo();

        if ((! $isHttps && ! $isLocalDemo)
            || $host === ''
            || isset($parts['user'])
            || isset($parts['pass'])
            || isset($parts['query'])
            || isset($parts['fragment'])
            || ! $target->matchesHost($urlHost)
            || $target->is_demo
            || ! $target->permitsUrl($target->url)) {
            throw new RuntimeException('This target is not eligible for an approved-port check.');
        }

        $ports = array_values(array_unique(array_map(
            'intval',
            preg_split('/\s*,\s*/', trim((string) $target->permitted_ports)) ?: [],
        )));
        if ($ports === [] || count($ports) > self::PORT_CHECK_LIMIT) {
            throw new RuntimeException('The approved-port check requires 1 to 16 explicitly permitted ports.');
        }

        $address = $isLocalDemo ? '127.0.0.1' : $this->resolvePublicAddress($host);
        $results = [];
        $issues = [];

        foreach ($ports as $port) {
            if ($port < 1 || $port > 65535 || ! $target->permitsPort($port)) {
                throw new RuntimeException('The approved-port list contains an invalid or unpermitted port.');
            }

            $probe = $this->portProbe->check($address, $port);
            $service = self::SENSITIVE_PORTS[$port][0] ?? null;
            $results[] = [
                'port' => $port,
                'protocol' => 'TCP',
                'state' => $probe['state'],
                'elapsed_ms' => $probe['elapsed_ms'],
                'service_hint' => $service,
            ];

            if ($probe['state'] === 'open' && $service !== null) {
                $issues[] = [
                    'port' => $port,
                    'service' => $service,
                    'severity' => self::SENSITIVE_PORTS[$port][1],
                ];
            }
        }

        $openCount = count(array_filter($results, static fn (array $result): bool => $result['state'] === 'open'));
        $methodology = 'One TCP connect attempt per explicitly permitted port (maximum 16). No port ranges, service fingerprinting, or exploit probes were used.';
        $evidence = "Checked {$address} on ".count($ports).' explicitly permitted TCP ports; '.$openCount.' accepted a connection.';
        $session = [
            'name' => AssessmentSession::PORT_CHECK_NAME,
            'methodology' => $methodology,
            'status' => 'Completed',
            'category' => 'Security Configuration',
            'evidence' => $evidence,
            'scan_result' => [
                'host' => $host,
                'ports' => $results,
                'finding_ids' => [],
            ],
        ];

        return DB::transaction(function () use ($target, $issues, $session): AssessmentSession {
            Target::query()->whereKey($target->id)->lockForUpdate()->firstOrFail();
            $session['scan_result']['finding_ids'] = $this->recordPortFindings($target, $issues);

            return $target->sessions()->create($session);
        }, attempts: 3);
    }

    /**
     * @param  list<array{title: string, severity: string, evidence: string, remediation: string}>  $issues
     * @param  list<array{interpretation: string, remediation: string, validation: string, severity: string, provider: string}>  $reviews
     * @return list<int>
     */
    private function recordFindings(Target $target, string $url, array $issues, array $reviews, int $status, string $protocol): array
    {
        $findingIds = [];

        foreach ($issues as $index => $issue) {
            $advisory = $reviews[$index];
            $evidence = $this->sanitizer->redact("{$protocol} GET returned HTTP {$status}. ".$issue['evidence']);
            $legacyEvidence = $this->sanitizer->redact("{$protocol} HEAD returned HTTP {$status}. ".$issue['evidence']);
            $identity = [
                'target_id' => $target->id,
                'title' => $issue['title'],
                'source' => self::FINDING_SOURCE,
            ];
            $finding = Finding::query()->where($identity)
                ->where(fn ($query) => $query->where('affected_url', $url)->orWhereNull('affected_url'))
                ->whereIn('evidence', [$evidence, $legacyEvidence])
                ->latest('id')
                ->first() ?? new Finding([...$identity, 'affected_url' => $url, 'evidence' => $evidence]);

            if ($finding->exists) {
                if ($advisory['provider'] === 'Groq' || ($finding->ai_advisory['provider'] ?? null) !== 'Groq') {
                    $finding->forceFill(['ai_advisory' => $advisory])->save();
                }
                $findingIds[] = $finding->id;

                continue;
            }

            $finding->fill([
                'status' => 'Needs Review',
                'affected_component' => $target->host,
                'category' => 'Security Configuration',
                'severity' => $issue['severity'],
                'evidence' => $evidence,
                'ai_interpretation' => $advisory['interpretation'],
                'reproduction_notes' => "One {$protocol} GET request to the approved page. Redirects were disabled.",
                'remediation' => $advisory['remediation'] ?: $issue['remediation'],
            ]);
            $finding->forceFill(['ai_advisory' => $advisory])->save();
            $findingIds[] = $finding->id;
        }

        return $findingIds;
    }

    /** @param list<array{port: int, service: string, severity: string}> $issues
     *  @return list<int>
     */
    private function recordPortFindings(Target $target, array $issues): array
    {
        $findingIds = [];

        foreach ($issues as $issue) {
            $title = "Potentially exposed {$issue['service']} service";
            $evidence = "A TCP connection to {$target->host}:{$issue['port']} succeeded from the hosted assessment service. The service identity and access controls were not verified; this is an exposure candidate, not confirmation of a vulnerability.";
            $finding = Finding::query()->firstOrCreate(
                [
                    'target_id' => $target->id,
                    'title' => $title,
                    'source' => self::PORT_FINDING_SOURCE,
                    'evidence' => $evidence,
                ],
                [
                    'affected_component' => "{$target->host}:{$issue['port']}/TCP",
                    'category' => 'Security Configuration',
                    'severity' => $issue['severity'],
                    'status' => 'Needs Review',
                    'ai_interpretation' => 'A sensitive TCP port accepted a connection, but this check did not identify the service or test its authentication.',
                    'reproduction_notes' => 'One TCP connect attempt to an explicitly permitted port; no service fingerprinting or protocol requests.',
                    'remediation' => 'Verify that the service is required and restrict access using the host firewall or network access controls.',
                ],
            );
            $findingIds[] = $finding->id;
        }

        return $findingIds;
    }

    private function pageSampleSink(): FnStream
    {
        $buffer = Utils::streamFor('');

        return FnStream::decorate($buffer, [
            'write' => static function (string $chunk) use ($buffer): int {
                $remaining = self::PAGE_SAMPLE_BYTES - $buffer->tell();
                if ($remaining > 0) {
                    $buffer->write(substr($chunk, 0, $remaining));
                }

                return strlen($chunk);
            },
        ]);
    }

    /** @return array{outcome: string, issues: list<array{title: string, severity: string, evidence: string, remediation: string}>} */
    private function reviewHtml(Response $response, bool $isHttps): array
    {
        $mediaType = strtolower(trim(explode(';', $response->header('Content-Type'), 2)[0]));
        if (! $response->successful() || $mediaType !== 'text/html') {
            return ['outcome' => 'HTML checks require a successful text/html response.', 'issues' => []];
        }

        $body = $response->toPsrResponse()->getBody();
        $body->rewind();
        $sample = $body->read(self::PAGE_SAMPLE_BYTES);
        if (trim($sample) === '') {
            return ['outcome' => 'The response contained no HTML to review.', 'issues' => []];
        }

        $document = HTMLDocument::createFromString($sample, LIBXML_NOERROR);
        $issues = [];

        foreach ($document->querySelectorAll('form') as $form) {
            if ($form->querySelector('input[type="password" i][name]:not([name=""]):not([disabled]):not([form])') === null) {
                continue;
            }

            $method = strtolower(trim($form->getAttribute('method') ?? ''));
            if (in_array($method, ['', 'get'], true)) {
                $issues['password_get'] = [
                    'title' => 'Password form defaults to GET',
                    'severity' => 'Medium',
                    'evidence' => 'The sampled HTML contains a password form with GET or no explicit method. GET submissions can place form data in the URL.',
                    'remediation' => 'Configure the password form to submit via POST over HTTPS and verify the server rejects credentials in URL parameters.',
                ];
            }

            if ($isHttps && $method !== 'dialog' && str_starts_with(strtolower(trim($form->getAttribute('action') ?? '')), 'http://')) {
                $issues['password_http'] = [
                    'title' => 'Password form targets plaintext HTTP',
                    'severity' => 'Medium',
                    'evidence' => 'An HTTPS page declares an HTTP action on a form that contains a password field.',
                    'remediation' => 'Use an HTTPS form action and review server configuration to ensure credentials are handled over TLS.',
                ];
            }
        }

        if ($isHttps && $document->querySelector('script[src^="http://" i], iframe[src^="http://" i], link[rel~="stylesheet" i][href^="http://" i]') !== null) {
            $issues[] = [
                'title' => 'HTTPS page references active content over HTTP',
                'severity' => 'Low',
                'evidence' => 'The sampled HTML declares a script, stylesheet, or frame with a plaintext HTTP URL.',
                'remediation' => 'Serve page dependencies over HTTPS and verify that the page loads without mixed-content warnings.',
            ];
        }

        return ['outcome' => 'Reviewed up to the first 64 KiB of HTML without loading linked resources.', 'issues' => array_values($issues)];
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

    private function headerIssues(array $headers, bool $isHttps): array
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
        if ($isHttps && ! preg_match('/(?:^|;)\s*max-age\s*=\s*("?)0*[1-9]\d*\1\s*(?:;|$)/i', $hsts)) {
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

        $referrerHeader = strtolower(implode(',', $headers['referrer-policy'] ?? []));
        $referrerPolicies = array_intersect(array_map('trim', explode(',', $referrerHeader)), [
            'no-referrer', 'no-referrer-when-downgrade', 'origin', 'origin-when-cross-origin',
            'same-origin', 'strict-origin', 'strict-origin-when-cross-origin', 'unsafe-url',
        ]);

        if (trim($referrerHeader) === '') {
            $issues[] = [
                'title' => 'Missing Referrer-Policy header',
                'severity' => 'Low',
                'evidence' => 'The response did not include Referrer-Policy.',
                'remediation' => 'Set a deliberate Referrer-Policy, such as strict-origin-when-cross-origin, based on application requirements.',
            ];
        } elseif (end($referrerPolicies) === 'unsafe-url') {
            $issues[] = [
                'title' => 'Overly permissive Referrer-Policy',
                'severity' => 'Low',
                'evidence' => 'The Referrer-Policy header’s last recognized value is unsafe-url. Browsers that apply it can send the referring URL path and query to other origins.',
                'remediation' => 'Use a less permissive referrer policy, such as strict-origin-when-cross-origin or no-referrer.',
            ];
        }

        return $issues;
    }

    private function cookieIssues(array $cookies, bool $isHttps): array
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

            if ($isHttps && ! in_array('secure', $attributes, true)) {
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
