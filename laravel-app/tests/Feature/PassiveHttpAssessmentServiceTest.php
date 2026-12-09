<?php

namespace Tests\Feature;

use App\Models\Finding;
use App\Models\Target;
use App\Services\PassiveHttpAssessmentService;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\Http;
use RuntimeException;
use Tests\TestCase;

class PassiveHttpAssessmentServiceTest extends TestCase
{
    use RefreshDatabase;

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
