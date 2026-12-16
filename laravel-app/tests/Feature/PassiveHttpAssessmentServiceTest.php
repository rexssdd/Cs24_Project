<?php

namespace Tests\Feature;

use App\Models\AssessmentSession;
use App\Models\Finding;
use App\Models\Target;
use App\Services\PassiveHttpAssessmentService;
use App\Services\TcpPortProbe;
use Closure;
use GuzzleHttp\Handler\CurlFactory;
use GuzzleHttp\Promise\PromiseInterface;
use GuzzleHttp\TransferStats;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\Http;
use PHPUnit\Framework\Attributes\TestWith;
use Psr\Http\Message\RequestInterface;
use RuntimeException;
use Tests\TestCase;

class PassiveHttpAssessmentServiceTest extends TestCase
{
    use RefreshDatabase;

    protected function setUp(): void
    {
        parent::setUp();

        config(['services.groq.key' => null]);
    }

    public function test_assessor_can_run_a_website_scan_and_see_the_latest_result_for_that_target(): void
    {
        Http::preventStrayRequests();
        Http::globalMiddleware(static function (callable $handler): Closure {
            return static function (RequestInterface $request, array $options) use ($handler): PromiseInterface {
                // Validate the real cURL options before serving the simulated response.
                $factory = new CurlFactory(0);
                $factory->release($factory->create($request, $options));
                self::assertSame('', $options['proxy'] ?? null);

                return $handler($request, $options);
            };
        });
        $secureHeaders = [
            'Content-Security-Policy' => "default-src 'self'; frame-ancestors 'none'",
            'X-Content-Type-Options' => 'nosniff',
            'Strict-Transport-Security' => 'max-age=31536000',
            'Referrer-Policy' => 'unsafe-url, strict-origin-when-cross-origin',
        ];
        $alertHeaders = [
            ...$secureHeaders,
            'Content-Security-Policy' => 'script-src https://cdn.example/frame-ancestors',
            'Strict-Transport-Security' => 'x-max-age=31536000',
            'X-Frame-Options' => 'ALLOWALL',
            'Referrer-Policy' => ['no-referrer', 'unsafe-url, unsupported-token'],
        ];
        Http::fake([
            'https://8.8.8.8:8443/' => Http::sequence()
                ->push('', 204, $secureHeaders)
                ->push('', 200, $alertHeaders)
                ->push('', 200, $alertHeaders)
                ->push('', 204, $secureHeaders),
        ]);
        $target = Target::create([
            'name' => 'Authorized scan target',
            'url' => 'https://8.8.8.8:8443/',
            'host' => '8.8.8.8',
            'permitted_ports' => '443, 8443',
            'authorization_ref' => 'TEST-AUTHORIZATION',
            'owner_approval_ref' => 'TEST-OWNER-APPROVAL',
            'module_boundaries' => 'HTTPS response headers',
            'active' => true,
        ]);

        $this->withSession(['assessor_authenticated' => true]);
        $this->get(route('targets.index'))->assertOk()
            ->assertSee('Run connection check')
            ->assertSee('>Run OWASP</button>', false);

        $destination = route('targets.index').'#target-'.$target->id;
        $this->post(route('targets.passive-assessment', $target))->assertRedirect($destination);
        $this->assertDatabaseEmpty('findings');
        $legacyAlert = $target->findings()->create([
            'title' => 'Missing or ineffective HSTS header',
            'affected_component' => $target->host,
            'category' => 'Security Configuration',
            'severity' => 'Low',
            'status' => 'Needs Review',
            'source' => PassiveHttpAssessmentService::FINDING_SOURCE,
            'evidence' => 'HTTPS HEAD returned HTTP 200. The HTTPS response did not include a Strict-Transport-Security header with a positive max-age.',
        ]);
        $this->post(route('targets.passive-assessment', $target))->assertRedirect($destination)->assertSessionHas('success');

        $findings = $target->findings()->where('source', 'Passive HTTP')->orderBy('id')->get();
        $this->assertSame([
            'Missing or ineffective HSTS header',
            'Missing clickjacking protection header',
            'Overly permissive Referrer-Policy',
        ], $findings->pluck('title')->all());
        $hstsFinding = $findings[0];
        $frameFinding = $findings[1];
        $this->assertTrue($hstsFinding->is($legacyAlert));

        $this->get(route('targets.index'))->assertOk()
            ->assertSee('HTTPS passive scan results')
            ->assertSee('Legacy one-response passive check alerts (not ZAP)')
            ->assertSee('8443/TCP')
            ->assertSee('HTTP 200')
            ->assertSee('The response did not set cookies.')
            ->assertSee(route('findings.show', $hstsFinding))
            ->assertSee('Needs Review')
            ->assertDontSee('HTTP 204');

        $this->get(route('findings.show', $hstsFinding))
            ->assertOk()
            ->assertSee('Assessor verification')
            ->assertSee($destination);
        $this->put(route('findings.update', $hstsFinding), [
            'status' => 'Confirmed', 'severity' => 'Low', 'justification' => 'Verified the header configuration.',
        ])->assertRedirect(route('findings.show', $hstsFinding));
        $this->put(route('findings.update', $frameFinding), [
            'status' => 'Rejected', 'severity' => 'Low', 'justification' => 'Verified that the response cannot be framed.',
        ])->assertRedirect(route('findings.show', $frameFinding));

        $this->post(route('targets.passive-assessment', $target))->assertRedirect($destination);
        $this->get(route('targets.index'))->assertOk()->assertSee('Confirmed')->assertSee('Rejected');
        $this->assertDatabaseCount('findings', 3);

        $this->post(route('targets.passive-assessment', $target))->assertRedirect($destination);
        $this->get(route('targets.index'))->assertOk()
            ->assertSee('HTTP 204')
            ->assertSee('This one-response check observed none of its listed conditions; it did not run ZAP and does not establish that the site is secure.')
            ->assertDontSee($hstsFinding->title)
            ->assertDontSee($frameFinding->title);
        $this->assertDatabaseCount('assessment_sessions', 4);
        $this->assertDatabaseCount('verification_histories', 2);
        Http::assertSentCount(4);
        Http::assertSent(fn (Request $request): bool => $request->method() === 'GET'
            && $request->url() === 'https://8.8.8.8:8443/');
    }

    #[TestWith([3000])]
    #[TestWith([5000])]
    #[TestWith([5173])]
    #[TestWith([8000])]
    #[TestWith([8080])]
    public function test_local_demo_presets_support_connection_and_passive_checks(int $port): void
    {
        $this->app->detectEnvironment(fn (): string => 'local');
        $targetUrl = "http://127.0.0.1:{$port}/";
        Http::preventStrayRequests();
        Http::fake([
            $targetUrl => Http::sequence()
                ->push('', 204)
                ->push('', 200, ['Set-Cookie' => 'session=fixture; SameSite=Lax; HttpOnly']),
        ]);

        $csrfToken = str_repeat('a', 40);
        $this->withSession(['assessor_authenticated' => true, '_token' => $csrfToken])
            ->withHeader('X-CSRF-TOKEN', $csrfToken)
            ->post(route('targets.store'), [
                'name' => 'Local demo website',
                'url' => $targetUrl,
                'permitted_ports' => (string) $port,
                'authorization_ref' => 'TEST-AUTHORIZATION',
                'owner_approval_ref' => 'TEST-OWNER-APPROVAL',
                'module_boundaries' => 'Public page response',
            ])->assertRedirect(route('targets.index'));
        $target = Target::query()->sole();
        $scanUrl = route('targets.passive-assessment', $target);
        $destination = route('targets.index').'#target-'.$target->id;

        $this->post($scanUrl, ['check' => 'connection'])->assertRedirect($destination)
            ->assertSessionHas('success', 'Connection check completed.');
        $this->assertDatabaseEmpty('findings');
        $this->assertDatabaseHas('assessment_sessions', ['target_id' => $target->id, 'name' => AssessmentSession::CONNECTION_CHECK_NAME]);
        $this->get(route('targets.index'))->assertOk()
            ->assertSee('HTTP connection results')
            ->assertSee("{$port}/TCP")
            ->assertSee('data-demo-port="'.$port.'"', false)
            ->assertSee('HTTP 204')
            ->assertSee('Plain HTTP')
            ->assertSee('Connection interpretation')
            ->assertSee('Local guidance')
            ->assertSee('Select Run OWASP to check for alerts.');

        $this->post($scanUrl, ['check' => 'passive'])->assertRedirect($destination)->assertSessionHas('success');
        $this->assertDatabaseHas('assessment_sessions', ['target_id' => $target->id, 'name' => PassiveHttpAssessmentService::LOCAL_SESSION_NAME]);
        $this->assertDatabaseMissing('findings', ['title' => 'Missing or ineffective HSTS header']);
        $this->assertDatabaseMissing('findings', ['title' => 'Cookie missing Secure attribute']);
        $this->get(route('targets.index'))->assertOk()
            ->assertSee('HTTP 204')
            ->assertSee('Missing Content-Security-Policy header');
        Http::assertSentCount(2);
        Http::assertSent(fn (Request $request): bool => $request->method() === 'HEAD'
            && $request->url() === $targetUrl);
        Http::assertSent(fn (Request $request): bool => $request->method() === 'GET'
            && $request->url() === $targetUrl);
    }

    public function test_passive_scan_automatically_reviews_all_alerts_without_assigning_final_status(): void
    {
        config(['services.groq.key' => 'fake-groq-key']);
        $groqUrl = 'https://api.groq.com/openai/v1/chat/completions';
        $targetUrl = 'https://8.8.8.8/private-response/';
        $review = [
            'interpretation' => 'The response did not establish an HSTS policy.',
            'remediation' => 'Review the HTTPS response configuration.',
            'validation' => 'Compare the configured HSTS policy with the recorded response.',
            'severity' => 'Medium',
            'status' => 'Confirmed',
        ];
        Http::preventStrayRequests();
        Http::fake([
            $targetUrl => Http::response('', 200, [
                'Content-Security-Policy' => "frame-ancestors 'none'",
                'X-Content-Type-Options' => 'nosniff',
                'Set-Cookie' => 'session=fixture-secret; Secure; SameSite=Lax; HttpOnly',
            ]),
            $groqUrl => Http::response([
                'choices' => [['message' => ['content' => json_encode(['alerts' => [1 => $review, 99 => $review]])]]],
            ]),
        ]);
        $target = Target::create([
            'name' => 'Authorized passive scan target',
            'url' => $targetUrl,
            'host' => '8.8.8.8',
            'permitted_ports' => '443',
            'authorization_ref' => 'TEST-AUTHORIZATION',
            'owner_approval_ref' => 'TEST-OWNER-APPROVAL',
            'module_boundaries' => 'Public page response',
            'active' => true,
        ]);

        $this->withSession(['assessor_authenticated' => true])
            ->post(route('targets.passive-assessment', $target), ['check' => 'passive'])
            ->assertRedirect(route('targets.index').'#target-'.$target->id);

        $alerts = $target->findings()->orderBy('id')->get();
        $this->assertCount(2, $alerts);
        $this->assertSame(['Needs Review', 'Needs Review'], $alerts->pluck('status')->all());
        $this->assertSame(['Groq', 'Local guidance'], $alerts->pluck('ai_advisory.provider')->all());
        $this->assertSame('Low', $alerts[0]->severity);
        $this->assertSame('Medium', $alerts[0]->ai_advisory['severity']);
        $this->assertArrayNotHasKey('status', $alerts[0]->ai_advisory);
        $this->assertDatabaseEmpty('verification_histories');
        $this->get(route('findings.index'))->assertOk()
            ->assertSee('Security alerts')
            ->assertSee($alerts[0]->title)
            ->assertSee($alerts[1]->title)
            ->assertSee('Local guidance');
        $this->get(route('findings.show', $alerts[0]))->assertOk()
            ->assertSee('Automatic alert review')
            ->assertSee($review['interpretation'])
            ->assertDontSee('Analyze evidence');

        Http::assertSentCount(2);
        Http::assertSent(function (Request $request) use ($groqUrl, $alerts): bool {
            if ($request->url() !== $groqUrl) {
                return false;
            }

            $metadata = json_decode($request->data()['messages'][1]['content'], true);

            return $metadata['http_status'] === 200 && $metadata['protocol'] === 'HTTPS'
                && array_column($metadata['observations'], 'title') === $alerts->pluck('title')->all()
                && ! str_contains($request->body(), 'fixture-secret')
                && ! str_contains($request->body(), 'private-response')
                && ! str_contains($request->body(), '8.8.8.8');
        });
    }

    public function test_connection_check_sends_only_connection_metadata_and_saves_the_ai_interpretation(): void
    {
        config(['services.groq.key' => 'fake-groq-key']);
        $groqUrl = 'https://api.groq.com/openai/v1/chat/completions';
        $targetUrl = 'https://8.8.8.8:8443/private-scope-fixture/';
        Http::preventStrayRequests();
        Http::globalOptions([
            'on_stats' => static fn (TransferStats $stats): TransferStats => new TransferStats(
                $stats->getRequest(), $stats->getResponse(), handlerStats: ['starttransfer_time' => 0.042],
            ),
        ]);
        Http::fake([
            $targetUrl => Http::response('', 302, [
                'Location' => 'https://outside.example/',
                'Set-Cookie' => 'session=fixture-secret',
            ]),
            $groqUrl => Http::response([
                'choices' => [['message' => ['content' => json_encode([
                    'interpretation' => 'The endpoint responded with an HTTP redirect over verified TLS.',
                ])]]],
            ]),
        ]);
        $target = Target::create([
            'name' => 'Private scope fixture',
            'url' => $targetUrl,
            'host' => '8.8.8.8',
            'permitted_ports' => '8443',
            'authorization_ref' => 'TEST-AUTHORIZATION',
            'owner_approval_ref' => 'TEST-OWNER-APPROVAL',
            'module_boundaries' => 'Public page response',
            'active' => true,
        ]);

        $this->withSession(['assessor_authenticated' => true])
            ->post(route('targets.passive-assessment', $target), ['check' => 'connection'])
            ->assertRedirect(route('targets.index').'#target-'.$target->id);

        $result = $target->connectionChecks()->sole()->scan_result;
        $this->assertSame('Groq', $result['connection_advisory']['provider']);
        $this->assertSame('HEAD', $result['method']);
        $this->assertSame('1.1', $result['http_version']);
        $this->assertSame(42, $result['first_byte_ms']);
        $this->assertTrue($result['redirect_received']);
        $this->assertDatabaseEmpty('findings');
        $this->get(route('targets.index'))->assertOk()
            ->assertSee('The endpoint responded with an HTTP redirect over verified TLS.')
            ->assertSee('Time to first byte')
            ->assertSee('42 ms')
            ->assertSee('Received. The check stopped at the registered URL.')
            ->assertDontSee('outside.example');
        Http::assertSentCount(2);
        Http::assertSent(fn (Request $request): bool => $request->url() === $groqUrl
            && $request->method() === 'POST'
            && json_decode($request->data()['messages'][1]['content'], true) === [
                'method' => 'HEAD',
                'protocol' => 'HTTPS',
                'port' => 8443,
                'http_status' => 302,
                'tls_certificate_verified' => true,
                'redirects_followed' => false,
            ]);
    }

    public function test_owasp_results_are_visible_without_a_prior_connection_check(): void
    {
        Http::preventStrayRequests();
        Http::fake([
            'https://8.8.8.8/' => Http::response('', 200, [
                'X-Content-Type-Options' => 'nosniff',
                'Strict-Transport-Security' => 'max-age=31536000',
            ]),
        ]);
        $target = Target::create([
            'name' => 'OWASP-only target',
            'url' => 'https://8.8.8.8/',
            'host' => '8.8.8.8',
            'permitted_ports' => '443',
            'authorization_ref' => 'TEST-AUTHORIZATION',
            'owner_approval_ref' => 'TEST-OWNER-APPROVAL',
            'module_boundaries' => 'Public page response',
            'active' => true,
        ]);

        $this->withSession(['assessor_authenticated' => true])
            ->post(route('targets.passive-assessment', $target), ['check' => 'passive'])
            ->assertRedirect(route('targets.index').'#target-'.$target->id);

        $this->assertDatabaseMissing('assessment_sessions', [
            'target_id' => $target->id,
            'name' => AssessmentSession::CONNECTION_CHECK_NAME,
        ]);
        $this->get(route('targets.index'))->assertOk()
            ->assertSee('Legacy one-response passive check alerts (not ZAP)')
            ->assertDontSee('Connection observed')
            ->assertSee('Missing Content-Security-Policy header');
    }

    public function test_approved_port_check_probes_only_permitted_ports_and_saves_sensitive_open_ports_as_findings(): void
    {
        $probe = \Mockery::mock(TcpPortProbe::class);
        $probe->shouldReceive('check')->once()->with('8.8.8.8', 443)
            ->andReturn(['state' => 'open', 'elapsed_ms' => 12]);
        $probe->shouldReceive('check')->once()->with('8.8.8.8', 3306)
            ->andReturn(['state' => 'open', 'elapsed_ms' => 18]);
        $probe->shouldReceive('check')->once()->with('8.8.8.8', 6379)
            ->andReturn(['state' => 'closed', 'elapsed_ms' => 2]);
        $this->app->instance(TcpPortProbe::class, $probe);
        $target = Target::create([
            'name' => 'Authorized port-check target',
            'url' => 'https://8.8.8.8/',
            'host' => '8.8.8.8',
            'permitted_ports' => '443',
            'authorization_ref' => 'TEST-AUTHORIZATION',
            'owner_approval_ref' => 'TEST-OWNER-APPROVAL',
            'module_boundaries' => 'Explicitly approved TCP ports',
            'active' => true,
        ]);

        $destination = route('targets.index').'#target-'.$target->id;
        $this->withSession(['assessor_authenticated' => true])
            ->post(route('targets.scope', $target), [
                'permitted_ports' => '443, 3306, 6379',
                'authorization_ref' => 'UPDATED-TEST-AUTHORIZATION',
                'owner_approval_ref' => 'UPDATED-TEST-OWNER-APPROVAL',
            ])->assertRedirect($destination)
            ->assertSessionHas('success', 'Authorized scan scope updated.');
        $this->assertDatabaseHas('targets', [
            'id' => $target->id,
            'permitted_ports' => '443, 3306, 6379',
            'authorization_ref' => 'UPDATED-TEST-AUTHORIZATION',
            'owner_approval_ref' => 'UPDATED-TEST-OWNER-APPROVAL',
        ]);

        $this->post(route('targets.passive-assessment', $target), ['check' => 'ports'])
            ->assertRedirect($destination)
            ->assertSessionHas('success', 'Approved-port check completed.');

        $run = $target->portChecks()->sole();
        $this->assertSame(['open', 'open', 'closed'], array_column($run->scan_result['ports'], 'state'));
        $this->assertCount(1, $run->alertIds());
        $this->assertDatabaseHas('findings', [
            'id' => $run->alertIds()[0],
            'title' => 'Potentially exposed MySQL service',
            'severity' => 'High',
            'status' => 'Needs Review',
            'source' => PassiveHttpAssessmentService::PORT_FINDING_SOURCE,
        ]);
        $this->get(route('targets.index'))->assertOk()
            ->assertSee('Potentially exposed MySQL service')
            ->assertSee('This is a bounded TCP connect check, not a full Nmap scan.');
    }

    public function test_approved_port_check_rejects_more_than_sixteen_ports_before_probing(): void
    {
        $probe = \Mockery::mock(TcpPortProbe::class);
        $probe->shouldNotReceive('check');
        $this->app->instance(TcpPortProbe::class, $probe);
        $ports = implode(', ', range(443, 459));
        $target = Target::create([
            'name' => 'Oversized port-check target',
            'url' => 'https://8.8.8.8/',
            'host' => '8.8.8.8',
            'permitted_ports' => $ports,
            'authorization_ref' => 'TEST-AUTHORIZATION',
            'owner_approval_ref' => 'TEST-OWNER-APPROVAL',
            'module_boundaries' => 'Explicitly approved TCP ports',
            'active' => true,
        ]);

        $this->withSession(['assessor_authenticated' => true])
            ->post(route('targets.passive-assessment', $target), ['check' => 'ports'])
            ->assertSessionHasErrors(['assessment' => 'The approved-port check requires 1 to 16 explicitly permitted ports.']);
        $this->assertDatabaseEmpty('assessment_sessions');
        $this->assertDatabaseEmpty('findings');
    }

    public function test_approved_port_check_rejects_private_network_targets_before_probing(): void
    {
        $probe = \Mockery::mock(TcpPortProbe::class);
        $probe->shouldNotReceive('check');
        $this->app->instance(TcpPortProbe::class, $probe);
        $target = Target::create([
            'name' => 'Private port-check target',
            'url' => 'https://127.0.0.1/',
            'host' => '127.0.0.1',
            'permitted_ports' => '443, 3306',
            'authorization_ref' => 'TEST-AUTHORIZATION',
            'owner_approval_ref' => 'TEST-OWNER-APPROVAL',
            'module_boundaries' => 'Explicitly approved TCP ports',
            'active' => true,
        ]);

        $this->withSession(['assessor_authenticated' => true])
            ->post(route('targets.passive-assessment', $target), ['check' => 'ports'])
            ->assertSessionHasErrors(['assessment' => 'Private, reserved, and local network targets are not reachable by this hosted passive checker.']);
        $this->assertDatabaseEmpty('assessment_sessions');
        $this->assertDatabaseEmpty('findings');
    }

    #[TestWith(['production', '127.0.0.1', 8000])]
    #[TestWith(['local', '127.0.0.1', 8001])]
    #[TestWith(['local', '127.0.0.2', 8000])]
    public function test_plain_http_targets_outside_the_local_demo_scope_are_rejected(string $environment, string $host, int $port): void
    {
        $this->app->detectEnvironment(fn (): string => $environment);
        Http::preventStrayRequests();
        $target = Target::create([
            'name' => 'Out-of-scope target',
            'url' => "http://{$host}:{$port}/",
            'host' => $host,
            'permitted_ports' => (string) $port,
            'authorization_ref' => 'TEST-AUTHORIZATION',
            'owner_approval_ref' => 'TEST-OWNER-APPROVAL',
            'module_boundaries' => 'Public page response',
            'active' => true,
        ]);

        $csrfToken = str_repeat('a', 40);
        $this->withSession(['assessor_authenticated' => true, '_token' => $csrfToken])
            ->withHeader('X-CSRF-TOKEN', $csrfToken)
            ->post(route('targets.passive-assessment', $target), ['check' => 'connection'])
            ->assertSessionHasErrors('assessment');
        Http::assertNothingSent();
        $this->assertDatabaseEmpty('assessment_sessions');
    }

    public function test_unreachable_website_displays_an_error_without_recording_a_completed_scan(): void
    {
        Http::preventStrayRequests();
        Http::fake(['https://8.8.8.8/' => Http::failedConnection()]);
        $target = Target::create([
            'name' => 'Unavailable scan target',
            'url' => 'https://8.8.8.8/',
            'host' => '8.8.8.8',
            'permitted_ports' => '443',
            'authorization_ref' => 'TEST-AUTHORIZATION',
            'owner_approval_ref' => 'TEST-OWNER-APPROVAL',
            'module_boundaries' => 'HTTPS response headers',
            'active' => true,
        ]);

        $this->withSession(['assessor_authenticated' => true])
            ->post(route('targets.passive-assessment', $target))
            ->assertRedirect(route('targets.index').'#target-'.$target->id)
            ->assertSessionHasErrors(['assessment' => 'Could not complete the HTTPS request to the registered target.']);

        Http::assertSentCount(1);
        $this->assertDatabaseEmpty('assessment_sessions');
        $this->assertDatabaseEmpty('findings');
    }

    public function test_it_checks_only_the_registered_public_https_url_and_records_review_items(): void
    {
        $targetRequestCount = 0;
        Http::fake(function (Request $request) use (&$targetRequestCount) {
            if ($request->url() === 'https://8.8.8.8/') {
                $targetRequestCount++;

                return Http::response('', 302, ['Location' => 'https://outside.example/']);
            }

            return Http::response('', 503);
        });

        $target = Target::create([
            'name' => 'Authorized test target',
            'url' => 'https://8.8.8.8/',
            'host' => '8.8.8.8',
            'permitted_ports' => '443',
            'authorization_ref' => 'TEST-AUTHORIZATION',
            'owner_approval_ref' => 'TEST-OWNER-APPROVAL',
            'module_boundaries' => 'HTTPS response headers',
            'active' => true,
        ]);

        $run = app(PassiveHttpAssessmentService::class)->assess($target);

        $this->assertGreaterThan(0, count($run->alertIds()));
        $this->assertSame(1, $targetRequestCount);
        Http::assertSent(fn (Request $request) => $request->method() === 'GET'
            && $request->url() === 'https://8.8.8.8/');
        $this->assertDatabaseHas('assessment_sessions', [
            'target_id' => $target->id,
            'status' => 'Completed',
        ]);
        $this->assertSame('Needs Review', Finding::query()->value('status'));
    }

    public function test_scan_results_show_all_saved_alerts_from_the_completed_run_even_if_a_newer_run_is_empty(): void
    {
        $target = Target::create([
            'name' => 'Authorized test target',
            'url' => 'https://example.test/',
            'host' => 'example.test',
            'permitted_ports' => '443',
            'authorization_ref' => 'TEST-AUTHORIZATION',
            'owner_approval_ref' => 'TEST-OWNER-APPROVAL',
            'module_boundaries' => 'HTTPS response headers',
            'active' => true,
        ]);

        $alerts = $target->findings()->createMany(array_map(static fn (int $number): array => [
            'title' => "Recorded passive alert {$number}",
            'affected_component' => 'Response headers',
            'category' => 'Security Configuration',
            'severity' => 'Low',
            'status' => 'Needs Review',
            'evidence' => 'Recorded header observation',
            'source' => $number === 17 ? 'ZAP' : PassiveHttpAssessmentService::FINDING_SOURCE,
        ], range(1, 17)));
        $session = [
            'name' => PassiveHttpAssessmentService::SESSION_NAME,
            'methodology' => 'Reviewed one HTTPS response.',
            'status' => 'Completed',
            'scan_result' => [
                'url' => $target->url,
                'port' => 443,
                'http_status' => 200,
                'cookie_outcome' => 'The response did not set cookies.',
                'finding_ids' => $alerts->modelKeys(),
            ],
        ];
        $completedRun = $target->sessions()->create($session);
        $session['scan_result']['finding_ids'] = [];
        $target->sessions()->create($session);

        $response = $this->withSession([
            'assessor_authenticated' => true,
            'scan_target_id' => $target->id,
            'scan_run_id' => $completedRun->id,
            'success' => 'Passive scan completed.',
        ])->get(route('targets.index'))->assertOk()
            ->assertSee('Scan just completed')
            ->assertSee('17 saved for this run')
            ->assertDontSee('This one-response check observed none of its listed conditions; it did not run ZAP and does not establish that the site is secure.');

        foreach ($alerts as $alert) {
            $response->assertSee($alert->title);
        }

        $this->withSession(['scan_run_id' => null])->get(route('targets.index'))->assertOk()
            ->assertSee('0 saved for this run')
            ->assertSee('View all alerts (17)')
            ->assertSee('This one-response check observed none of its listed conditions; it did not run ZAP and does not establish that the site is secure.');
    }

    public function test_it_records_missing_cookie_attributes_without_storing_cookie_values(): void
    {
        Http::preventStrayRequests();
        Http::fake(fn (Request $request) => $request->url() === 'https://8.8.8.8/'
            ? Http::response('', 200, ['Set-Cookie' => 'CoolMasterSession=demo-session-secret; Path=/'])
            : Http::failedConnection());

        $target = Target::create([
            'name' => 'Authorized test target',
            'url' => 'https://8.8.8.8/',
            'host' => '8.8.8.8',
            'permitted_ports' => '443',
            'authorization_ref' => 'TEST-AUTHORIZATION',
            'owner_approval_ref' => 'TEST-OWNER-APPROVAL',
            'module_boundaries' => 'HTTPS response headers',
            'active' => true,
        ]);

        app(PassiveHttpAssessmentService::class)->assess($target);

        $cookieFindings = Finding::where('target_id', $target->id)
            ->whereIn('title', [
                'Cookie missing Secure attribute',
                'Cookie missing SameSite attribute',
                'Session cookie missing HttpOnly attribute',
            ])
            ->get();

        $this->assertCount(3, $cookieFindings);
        $this->assertStringNotContainsString('demo-session-secret', $cookieFindings->pluck('evidence')->implode(' '));
        $secureFinding = $cookieFindings->firstWhere('title', 'Cookie missing Secure attribute');
        $this->assertNotNull($secureFinding);
        $this->assertStringContainsString('without the Secure flag', $secureFinding->ai_interpretation);
        $this->assertStringContainsString('Set Secure', $secureFinding->remediation);
        $this->assertSame('Needs Review', $secureFinding->status);
        $this->assertStringContainsString(
            'Reviewed attributes on cookies set by the response.',
            $target->sessions()->sole()->evidence,
        );
        Http::assertSent(fn (Request $request) => $request->method() === 'GET'
            && $request->url() === 'https://8.8.8.8/');
    }

    #[TestWith(['text/html; charset=UTF-8', 0, true])]
    #[TestWith(['application/json', 0, false])]
    #[TestWith(['text/html', 65_536, false])]
    public function test_passive_get_reviews_only_a_bounded_html_sample(string $contentType, int $padding, bool $expectsHtmlAlerts): void
    {
        Http::preventStrayRequests();
        $body = <<<'HTML'
            <!doctype html>
            <script src="http://outside.example/demo.js"></script>
            <form method="GET" action="http://outside.example/login">
                <input type="password" name="password" value="fixture-password">
            </form>
            HTML;
        Http::fake([
            'https://8.8.8.8/' => Http::response(str_repeat(' ', $padding).$body, 200, [
                'Content-Type' => $contentType,
                'Content-Security-Policy' => "frame-ancestors 'none'",
                'X-Content-Type-Options' => 'nosniff',
                'Strict-Transport-Security' => 'max-age=31536000',
                'Referrer-Policy' => 'no-referrer',
            ]),
        ]);
        $target = Target::create([
            'name' => 'Authorized HTML demo',
            'url' => 'https://8.8.8.8/',
            'host' => '8.8.8.8',
            'permitted_ports' => '443',
            'authorization_ref' => 'TEST-AUTHORIZATION',
            'owner_approval_ref' => 'TEST-OWNER-APPROVAL',
            'module_boundaries' => 'Single public response',
            'active' => true,
        ]);

        $run = app(PassiveHttpAssessmentService::class)->assess($target);

        $this->assertSame($expectsHtmlAlerts ? [
            'Password form defaults to GET',
            'Password form targets plaintext HTTP',
            'HTTPS page references active content over HTTP',
        ] : [], $target->findings()->orderBy('id')->pluck('title')->all());
        $this->assertCount($expectsHtmlAlerts ? 3 : 0, $run->alertIds());
        $savedEvidence = $target->findings()->pluck('evidence')->implode(' ');
        $this->assertStringNotContainsString('fixture-password', $savedEvidence);
        $this->assertStringNotContainsString('outside.example', $savedEvidence);
        Http::assertSentCount(1);
        Http::assertSent(fn (Request $request): bool => $request->method() === 'GET'
            && $request->url() === 'https://8.8.8.8/');
    }

    public function test_it_rejects_private_network_targets_without_sending_a_request(): void
    {
        Http::fake();
        $target = Target::create([
            'name' => 'Private target',
            'url' => 'https://127.0.0.1/',
            'host' => '127.0.0.1',
            'permitted_ports' => '443',
            'authorization_ref' => 'TEST-AUTHORIZATION',
            'owner_approval_ref' => 'TEST-OWNER-APPROVAL',
            'module_boundaries' => 'HTTPS response headers',
            'active' => true,
        ]);

        try {
            app(PassiveHttpAssessmentService::class)->assess($target);
            $this->fail('Private network targets must be rejected.');
        } catch (RuntimeException $exception) {
            $this->assertStringContainsString('Private, reserved, and local', $exception->getMessage());
        }

        $this->assertSame(0, Http::recorded()->count());
    }
}
