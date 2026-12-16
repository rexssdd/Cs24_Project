<?php

namespace Tests\Feature;

use App\Models\Finding;
use App\Models\Target;
use App\Services\PassiveHttpAssessmentService;
use Closure;
use GuzzleHttp\Handler\CurlFactory;
use GuzzleHttp\Promise\PromiseInterface;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\Http;
use Psr\Http\Message\RequestInterface;
use RuntimeException;
use Tests\TestCase;

class PassiveHttpAssessmentServiceTest extends TestCase
{
    use RefreshDatabase;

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
            'Referrer-Policy' => 'strict-origin-when-cross-origin',
        ];
        Http::fake([
            'https://8.8.8.8:8443/' => Http::sequence()
                ->push('', 204, $secureHeaders)
                ->push('', 200, [
                    ...$secureHeaders,
                    'Content-Security-Policy' => 'script-src https://cdn.example/frame-ancestors',
                    'Strict-Transport-Security' => 'x-max-age=31536000',
                    'X-Frame-Options' => 'ALLOWALL',
                ]),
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
        $this->get(route('targets.index'))->assertOk()->assertSee('Run website scan');

        $destination = route('targets.index').'#target-'.$target->id;
        $this->post(route('targets.passive-assessment', $target))->assertRedirect($destination);
        $this->assertDatabaseEmpty('findings');
        $this->post(route('targets.passive-assessment', $target))->assertRedirect($destination)->assertSessionHas('success');

        Http::assertSentCount(2);
        Http::assertSent(fn (Request $request): bool => $request->method() === 'HEAD'
            && $request->url() === 'https://8.8.8.8:8443/');
        $this->assertDatabaseCount('assessment_sessions', 2);
        $this->assertSame([
            'Missing or ineffective HSTS header',
            'Missing clickjacking protection header',
        ], $target->findings()->where('source', 'Passive HTTP')->where('status', 'Needs Review')->orderBy('id')->pluck('title')->all());
        $this->get(route('targets.index'))->assertOk()
            ->assertSee('Latest completed scan')
            ->assertSee('HTTPS responded on port 8443 with HTTP 200.')
            ->assertSee('The response did not set cookies.')
            ->assertDontSee('HTTPS responded on port 8443 with HTTP 204.');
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

        $observations = app(PassiveHttpAssessmentService::class)->assess($target);

        $this->assertGreaterThan(0, $observations);
        $this->assertSame(1, $targetRequestCount);
        Http::assertSent(fn (Request $request) => $request->method() === 'HEAD'
            && $request->url() === 'https://8.8.8.8/');
        $this->assertDatabaseHas('assessment_sessions', [
            'target_id' => $target->id,
            'status' => 'Completed',
        ]);
        $this->assertSame('Needs Review', Finding::query()->value('status'));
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
        Http::assertSent(fn (Request $request) => $request->method() === 'HEAD'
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
