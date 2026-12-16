<?php

namespace Tests\Feature;

use App\Models\Finding;
use App\Models\Target;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Http\Client\Request;
use Illuminate\Http\UploadedFile;
use Illuminate\Support\Facades\Http;
use Tests\TestCase;

class AssessmentWorkflowTest extends TestCase
{
    use RefreshDatabase;

    private const GROQ_ENDPOINT = 'https://api.groq.com/openai/v1/chat/completions';

    public function test_reviewed_excerpt_saves_a_groq_advisory_without_changing_the_assessor_decision(): void
    {
        config(['services.groq.key' => 'fake-groq-key', 'app.assessor_password' => 'test-password']);
        Http::preventStrayRequests();
        Http::fake([self::GROQ_ENDPOINT => Http::response([
            'choices' => [['message' => ['content' => json_encode([
                'interpretation' => 'The supplied observation suggests a configuration gap.',
                'remediation' => 'Review the browser security headers.',
                'validation' => 'Compare the local configuration to the recorded response.',
                'severity' => 'Critical',
                'category' => 'Security Configuration',
                'decision_rationale' => 'The response shows a missing header. Impact remains unverified.',
                'report_remediation' => 'Review the header policy and apply it consistently.',
            ])]]],
        ])]);
        $finding = $this->withFinding($this->target(), 'Sensitive internal title', 'Confirmed', 'Low');
        $originalVerification = $finding->only(['category', 'justification', 'remediation']);

        $this->post(route('findings.advisory', $finding), ['evidence_excerpt' => 'A browser header was absent.'])
            ->assertSessionHasErrors('approved_excerpt');

        $this->withSession(['assessor_authenticated' => false])
            ->post(route('findings.advisory', $finding), ['evidence_excerpt' => 'A browser header was absent.', 'approved_excerpt' => '1'])
            ->assertRedirect(route('login'));

        $this->withSession(['assessor_authenticated' => true])
            ->post(route('findings.advisory', $finding), ['evidence_excerpt' => 'A browser header was absent.', 'approved_excerpt' => '1'])
            ->assertRedirect(route('findings.show', $finding));

        $finding->refresh();
        $this->assertSame('Groq', $finding->ai_advisory['provider']);
        $this->assertSame('Critical', $finding->ai_advisory['severity']);
        $this->assertSame('Low', $finding->severity);
        $this->assertSame('Confirmed', $finding->status);
        $this->assertSame($originalVerification, $finding->only(['category', 'justification', 'remediation']));

        $this->get(route('findings.show', $finding))
            ->assertOk()
            ->assertDontSeeText('Draft excerpt from ZAP')
            ->assertSeeText('Suggested assessment category')
            ->assertSeeText('The response shows a missing header. Impact remains unverified.')
            ->assertSeeText('Review the header policy and apply it consistently.');
        Http::assertSent(fn (Request $request) => str_contains($request->body(), 'A browser header was absent.')
            && ! str_contains($request->body(), 'Sensitive internal title')
            && ! str_contains($request->body(), 'internal-evidence-fixture'));
    }

    public function test_executive_summary_stays_advisory_until_approved_and_becomes_stale_after_review_changes(): void
    {
        config(['services.groq.key' => 'fake-groq-key']);
        Http::preventStrayRequests();
        Http::fake([self::GROQ_ENDPOINT => Http::response([
            'choices' => [['message' => ['content' => json_encode([
                'summary' => 'One configuration issue was confirmed.',
                'priority' => 'Address confirmed configuration issues first.',
            ])]]],
        ])]);
        $target = $this->target();
        $confirmed = $this->withFinding($target, 'Confirmed header review', 'Confirmed', 'Low');
        $pending = $this->withFinding($target, 'Awaiting review', 'Needs Review', 'Critical');
        $reportUrl = route('report.index', ['target_id' => $target->id]);

        $this->post(route('report.advisory', $target))->assertRedirect($reportUrl);
        $this->post(route('report.advisory', $target))->assertRedirect($reportUrl);

        $draft = $target->refresh()->assessment_advisory;
        $this->get($reportUrl)->assertOk()
            ->assertViewHas('confirmed', fn ($findings) => $findings->modelKeys() === [$confirmed->id])
            ->assertSee('Executive narrative awaiting assessor approval.');
        $download = $this->get(route('report.csv', ['target_id' => $target->id]));
        $download->assertOk();
        $this->assertStringContainsString('Confirmed header review', $download->streamedContent());
        $this->assertStringNotContainsString('Awaiting review', $download->streamedContent());

        $this->post(route('report.advisory.approve', $target), [
            'draft_version' => $draft['version'], 'reviewer' => 'Test reviewer',
        ])->assertRedirect($reportUrl);
        $this->get($reportUrl)->assertSee('Reviewed by Test reviewer');

        $this->put(route('findings.update', $pending), ['status' => 'Confirmed', 'severity' => 'High'])
            ->assertRedirect(route('findings.show', $pending));
        $this->get($reportUrl)->assertSee('Findings or scope changed.')
            ->assertDontSee('One configuration issue was confirmed.');
        $this->post(route('report.advisory.approve', $target), [
            'draft_version' => $draft['version'], 'reviewer' => 'Test reviewer',
        ])->assertSessionHasErrors('advisory');

        Http::assertSentCount(1);
        Http::assertSent(function (Request $request): bool {
            $metrics = json_decode($request->data()['messages'][1]['content'], true);

            return $metrics['confirmed'] === 1 && $metrics['pending'] === 1
                && $metrics['confirmed_by_severity']['Critical'] === 0
                && ! str_contains($request->body(), 'internal-evidence-fixture');
        });
    }

    public function test_category_assessments_count_distinct_categories_even_without_candidate_findings(): void
    {
        $target = $this->target();

        foreach (['Authentication', 'Session Management', 'Security Configuration', 'Authentication'] as $category) {
            $this->post(route('sessions.store'), [
                'target_id' => $target->id,
                'name' => 'Authorized laboratory review',
                'category' => $category,
                'methodology' => 'Reviewed the observed behavior with a synthetic account.',
                'evidence' => 'Observed expected behavior. Reference LAB-01.',
            ])->assertRedirect(route('dashboard'));
        }

        $this->get(route('dashboard'))->assertOk()->assertSee('3/3 categories');
        $this->assertDatabaseCount('findings', 0);
    }

    public function test_dashboard_defaults_to_the_real_target_and_preserves_target_filtering(): void
    {
        $target = $this->target();
        $this->withFinding($target, 'Authorized target finding', 'Confirmed', 'Low');
        $demo = Target::create([
            'name' => 'Demo workspace', 'url' => 'https://demo.example/', 'host' => 'demo.example',
            'authorization_ref' => 'DEMO', 'owner_approval_ref' => 'DEMO',
            'module_boundaries' => 'Synthetic records', 'is_demo' => true,
        ]);
        $this->withFinding($demo, 'Synthetic fixture finding', 'Confirmed', 'Critical');

        $this->get(route('dashboard'))
            ->assertOk()
            ->assertSee('AI advisory workspace')
            ->assertSee('Authorized target finding')
            ->assertDontSee('Synthetic fixture finding');

        $this->get(route('dashboard', ['target_id' => $demo->id]))
            ->assertOk()
            ->assertSee('Synthetic fixture finding')
            ->assertDontSee('Authorized target finding');
    }

    public function test_zap_import_uses_in_scope_instances_and_rejects_mixed_scope_without_partial_writes(): void
    {
        config(['services.groq.key' => 'fake-groq-key']);
        Http::preventStrayRequests();
        Http::fake([self::GROQ_ENDPOINT => Http::failedConnection()]);
        $target = $this->target();

        $alert = ['name' => 'Missing header', 'instances' => [
            ['uri' => 'https://lab.example/app/booking?token=fixture', 'method' => 'GET', 'evidence' => 'fixture-raw-body'],
        ]];
        $upload = fn (array $alerts) => UploadedFile::fake()->createWithContent('zap.json', json_encode(['site' => [
            ['@name' => 'https://lab.example', 'alerts' => $alerts],
        ]]));

        $this->from(route('imports.index'))->post(route('imports.store'), [
            'target_id' => $target->id, 'source' => 'ZAP',
            'file' => $upload([$alert, ['name' => 'Excluded endpoint', 'uri' => 'https://lab.example/app/private/view']]),
        ])->assertSessionHasErrors('file');
        $this->assertDatabaseCount('findings', 0);
        $this->assertDatabaseCount('assessment_sessions', 0);

        for ($attempt = 0; $attempt < 2; $attempt++) {
            $this->post(route('imports.store'), [
                'target_id' => $target->id, 'source' => 'ZAP', 'file' => $upload([$alert]),
            ])->assertRedirect(route('imports.index'));
        }

        $finding = $target->findings()->sole();
        $this->assertSame('Needs Review', $finding->status);
        $this->assertSame('https://lab.example/app/booking', $finding->affected_url);
        $this->assertStringContainsString('GET https://lab.example/app/booking', $finding->evidence);
        $this->assertStringNotContainsString('fixture', $finding->evidence);

        $this->get(route('findings.show', $finding))
            ->assertOk()
            ->assertSeeText('Draft excerpt from ZAP')
            ->assertSee('OWASP ZAP reported "Missing header" for GET /app/booking.')
            ->assertDontSee('token=fixture')
            ->assertDontSee('fixture-raw-body');

        Http::assertNothingSent();
    }

    public function test_nmap_import_attributes_services_to_the_approved_host_and_rejects_unapproved_ports(): void
    {
        $target = $this->target();

        $this->from(route('imports.index'))->post(route('imports.store'), [
            'target_id' => $target->id, 'source' => 'Nmap',
            'file' => UploadedFile::fake()->createWithContent('nmap.txt', "Nmap scan report for lab.example\n8080/tcp open http\n"),
        ])->assertSessionHasErrors('file');

        $this->post(route('imports.store'), [
            'target_id' => $target->id, 'source' => 'Nmap',
            'file' => UploadedFile::fake()->createWithContent('nmap.txt', "Nmap scan report for lab.example\n443/tcp open https\n"),
        ])->assertRedirect(route('imports.index'));

        $this->assertDatabaseHas('findings', [
            'target_id' => $target->id, 'status' => 'Needs Review', 'source' => 'Nmap',
            'evidence' => 'lab.example | 443/tcp open https',
        ]);
        $this->assertDatabaseCount('findings', 1);
    }

    private function target(): Target
    {
        $this->withSession(['assessor_authenticated' => true]);

        return Target::create([
            'name' => 'Authorized laboratory', 'url' => 'https://lab.example/app', 'host' => 'lab.example',
            'permitted_ports' => '443', 'authorization_ref' => 'LAB-APPROVAL', 'owner_approval_ref' => 'OWNER-APPROVAL',
            'module_boundaries' => 'Laboratory application', 'scope_exclusions' => '/app/private',
        ]);
    }

    private function withFinding(Target $target, string $title, string $status, string $severity): Finding
    {
        return $target->findings()->create([
            'title' => $title, 'status' => $status, 'severity' => $severity, 'source' => 'Manual',
            'evidence' => 'internal-evidence-fixture', 'affected_component' => 'Application', 'category' => 'Security Configuration',
        ]);
    }
}
