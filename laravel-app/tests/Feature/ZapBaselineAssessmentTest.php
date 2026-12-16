<?php

namespace Tests\Feature;

use App\Models\Target;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\Http;
use Tests\TestCase;

class ZapBaselineAssessmentTest extends TestCase
{
    use RefreshDatabase;

    protected function setUp(): void
    {
        parent::setUp();

        config([
            'services.groq.key' => null,
            'services.zap.api_url' => 'http://zap.internal:8090',
            'services.zap.api_key' => 'test-zap-api-key',
        ]);
    }

    public function test_run_owasp_starts_a_scoped_zap_baseline_crawl_and_imports_only_in_scope_alerts(): void
    {
        Http::preventStrayRequests();
        Http::fake([
            'http://zap.internal:8090/*' => Http::sequence()
                ->push(['Result' => 'OK'])
                ->push(['contextId' => '3'])
                ->push(['Result' => 'OK'])
                ->push(['Result' => 'OK'])
                ->push(['Result' => 'OK'])
                ->push(['scan' => '4'])
                ->push(['status' => '100'])
                ->push(['recordsToScan' => '0'])
                ->push(['alerts' => [
                    [
                        'name' => 'Missing Content-Security-Policy header',
                        'risk' => 'Medium',
                        'confidence' => 'High',
                        'instances' => [
                            [
                                'url' => 'https://8.8.8.8/app/login',
                                'method' => 'GET',
                                'param' => '',
                                'evidence' => 'CSP header is missing.',
                            ],
                            [
                                'url' => 'https://8.8.8.8/app/admin/panel',
                                'method' => 'GET',
                            ],
                        ],
                        'description' => 'The response did not include a Content-Security-Policy header.',
                        'solution' => 'Configure a restrictive Content-Security-Policy.',
                    ],
                    [
                        'name' => 'Outside path alert',
                        'risk' => 'High',
                        'confidence' => 'High',
                        'url' => 'https://8.8.8.8/public',
                    ],
                    [
                        'name' => 'Outside host alert',
                        'risk' => 'High',
                        'confidence' => 'High',
                        'url' => 'https://outside.example/app/login',
                    ],
                ]]),
        ]);
        $target = Target::create([
            'name' => 'Authorized ZAP target',
            'url' => 'https://8.8.8.8/app/',
            'host' => '8.8.8.8',
            'permitted_ports' => '443',
            'authorization_ref' => 'TEST-AUTHORIZATION',
            'owner_approval_ref' => 'TEST-OWNER-APPROVAL',
            'module_boundaries' => 'Approved HTTPS application path',
            'scope_exclusions' => '/app/admin',
            'active' => true,
        ]);
        $this->withSession(['assessor_authenticated' => true]);
        $destination = route('targets.index').'#target-'.$target->id;

        $this->post(route('targets.passive-assessment', $target), ['check' => 'zap'])
            ->assertRedirect($destination)
            ->assertSessionHas('success', 'ZAP Baseline crawl started.');

        $run = $target->zapScans()->sole();
        $this->assertSame('In Progress', $run->status);
        $this->get(route('targets.index'))->assertOk()
            ->assertSee('ZAP Baseline scan in progress')
            ->assertSee('data-zap-poll-url', false);

        $this->get(route('targets.zap-status', [$target, $run]))
            ->assertOk()
            ->assertJsonPath('status', 'Completed')
            ->assertJsonPath('progress', 100)
            ->assertJsonPath('stage', 'complete');

        $run->refresh();
        $this->assertCount(1, $run->alertIds());
        $this->assertDatabaseHas('findings', [
            'id' => $run->alertIds()[0],
            'title' => 'Missing Content-Security-Policy header',
            'severity' => 'Medium',
            'status' => 'Needs Review',
            'source' => 'OWASP ZAP Baseline',
            'affected_url' => 'https://8.8.8.8/app/login',
        ]);
        $this->assertDatabaseCount('findings', 1);
        $this->get(route('targets.index'))->assertOk()
            ->assertSee('OWASP ZAP Baseline passive alerts')
            ->assertSee('Missing Content-Security-Policy header')
            ->assertSee('ZAP Baseline collected 1 in-scope passive alert(s).');

        Http::assertSent(fn (Request $request): bool => str_contains($request->url(), '/JSON/spider/action/scan/')
            && str_contains($request->url(), 'maxChildren=80')
            && $request->hasHeader('X-ZAP-API-Key', 'test-zap-api-key'));
        Http::assertSent(fn (Request $request): bool => str_contains($request->url(), '/JSON/spider/action/setOptionMaxDuration/')
            && str_contains($request->url(), 'Integer=2'));
        Http::assertSent(fn (Request $request): bool => str_contains($request->url(), '/JSON/context/action/includeInContext/')
            && str_contains($request->url(), 'app'));
        Http::assertNotSent(fn (Request $request): bool => str_contains($request->url(), '/JSON/ascan/'));
    }

    public function test_zap_baseline_requires_server_side_configuration(): void
    {
        config(['services.zap.api_url' => null]);
        Http::preventStrayRequests();
        $target = Target::create([
            'name' => 'Authorized ZAP target',
            'url' => 'https://8.8.8.8/',
            'host' => '8.8.8.8',
            'permitted_ports' => '443',
            'authorization_ref' => 'TEST-AUTHORIZATION',
            'owner_approval_ref' => 'TEST-OWNER-APPROVAL',
            'module_boundaries' => 'Approved HTTPS page',
            'active' => true,
        ]);

        $this->withSession(['assessor_authenticated' => true])
            ->post(route('targets.passive-assessment', $target), ['check' => 'zap'])
            ->assertSessionHasErrors(['assessment' => 'ZAP_API_URL is missing from this Laravel service\'s runtime environment.']);

        config(['services.zap.api_url' => 'http://zap.internal:8090', 'services.zap.api_key' => null]);
        $this->post(route('targets.passive-assessment', $target), ['check' => 'zap'])
            ->assertSessionHasErrors(['assessment' => 'ZAP_API_KEY is missing from this Laravel service\'s runtime environment.']);

        $this->assertDatabaseEmpty('assessment_sessions');
        Http::assertNothingSent();
    }

    public function test_zap_baseline_rejects_private_targets_before_contacting_zap(): void
    {
        Http::preventStrayRequests();
        $target = Target::create([
            'name' => 'Private ZAP target',
            'url' => 'https://127.0.0.1/',
            'host' => '127.0.0.1',
            'permitted_ports' => '443',
            'authorization_ref' => 'TEST-AUTHORIZATION',
            'owner_approval_ref' => 'TEST-OWNER-APPROVAL',
            'module_boundaries' => 'Approved HTTPS page',
            'active' => true,
        ]);

        $this->withSession(['assessor_authenticated' => true])
            ->post(route('targets.passive-assessment', $target), ['check' => 'zap'])
            ->assertSessionHasErrors(['assessment' => 'Private, reserved, and local network targets are not eligible for ZAP Baseline.']);

        $this->assertDatabaseEmpty('assessment_sessions');
        Http::assertNothingSent();
    }
}
