<?php

namespace Tests\Feature;

use App\Jobs\RunZapBaselineScan;
use App\Models\AssessmentSession;
use App\Models\Target;
use App\Services\ZapBaselineAssessmentService;
use App\Services\ZapBaselineRunner;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Queue;
use Tests\TestCase;

class ZapBaselineAssessmentTest extends TestCase
{
    use RefreshDatabase;

    protected function setUp(): void
    {
        parent::setUp();

        config(['services.groq.key' => null]);
    }

    public function test_run_owasp_starts_a_scoped_zap_baseline_crawl_and_imports_only_in_scope_alerts(): void
    {
        Queue::fake();
        $runner = $this->mock(ZapBaselineRunner::class);
        $runner->shouldReceive('scan')->once()->andReturn([
            'site' => [[
                'alerts' => [
                    [
                        'alert' => 'Missing Content-Security-Policy header',
                        'riskcode' => '2',
                        'confidence' => '3',
                        'pluginid' => '10038',
                        'desc' => 'The response did not include a Content-Security-Policy header.',
                        'solution' => 'Configure a restrictive Content-Security-Policy.',
                        'instances' => [
                            [
                                'uri' => 'https://8.8.8.8/app/login',
                                'method' => 'GET',
                                'param' => '',
                                'evidence' => 'CSP header is missing.',
                            ],
                            [
                                'uri' => 'https://8.8.8.8/app/admin/panel',
                                'method' => 'GET',
                            ],
                        ],
                    ],
                    [
                        'alert' => 'Outside path alert',
                        'riskcode' => '3',
                        'confidence' => '3',
                        'instances' => [['uri' => 'https://8.8.8.8/public']],
                    ],
                    [
                        'alert' => 'Outside host alert',
                        'riskcode' => '3',
                        'confidence' => '3',
                        'instances' => [['uri' => 'https://outside.example/app/login']],
                    ],
                ],
            ]],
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
        Queue::assertPushed(RunZapBaselineScan::class, fn (RunZapBaselineScan $job): bool => $job->targetId === $target->id
            && $job->sessionId === $run->id
            && $job->queue === 'zap');
        $this->get(route('targets.index'))->assertOk()
            ->assertSee('ZAP Baseline scan in progress')
            ->assertSee('data-zap-poll-url', false);

        app(ZapBaselineAssessmentService::class)->run($target->id, $run->id);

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
    }

    public function test_zap_baseline_does_not_require_an_external_api_configuration(): void
    {
        Queue::fake();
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
            ->assertSessionHas('success', 'ZAP Baseline crawl started.');

        $this->assertDatabaseCount('assessment_sessions', 1);
        Queue::assertPushed(RunZapBaselineScan::class);
    }

    public function test_getting_the_assessment_action_redirects_without_starting_a_scan(): void
    {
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
            ->get(route('targets.passive-assessment', $target))
            ->assertRedirect(route('targets.index').'#target-'.$target->id);

        $this->assertDatabaseEmpty('assessment_sessions');
    }

    public function test_zap_baseline_rejects_private_targets_before_contacting_zap(): void
    {
        Queue::fake();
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
        Queue::assertNothingPushed();
    }

    public function test_invalid_zap_report_marks_the_scan_as_failed_instead_of_zero_alerts(): void
    {
        Queue::fake();
        $runner = $this->mock(ZapBaselineRunner::class);
        $runner->shouldReceive('scan')->once()->andReturn(['site' => []]);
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
        $run = $target->sessions()->create([
            'name' => AssessmentSession::ZAP_BASELINE_NAME,
            'methodology' => 'Test scan',
            'status' => 'In Progress',
            'category' => 'Security Configuration',
            'evidence' => 'Queued',
            'scan_result' => ['stage' => 'queued', 'progress' => 0],
        ]);
        $job = new RunZapBaselineScan($target->id, $run->id);

        try {
            $job->handle(app(ZapBaselineAssessmentService::class));
            $this->fail('Expected an invalid ZAP report to fail the scan.');
        } catch (\RuntimeException $exception) {
            $job->failed($exception);
        }

        $this->assertSame('Failed', $run->fresh()->status);
        $this->assertSame('failed', $run->fresh()->scan_result['stage']);
    }
}
