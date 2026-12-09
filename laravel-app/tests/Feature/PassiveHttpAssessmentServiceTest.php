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
        Http::fake(fn () => Http::response('', 302, ['Location' => 'https://outside.example/']));

        $target = Target::create([
            'name' => 'Authorized test target',
            'url' => 'https://8.8.8.8/',
            'host' => '8.8.8.8',
            'permitted_ports' => '443',
            'authorization_ref' => 'TEST-AUTHORIZATION',
            'module_boundaries' => 'HTTPS response headers',
            'active' => true,
        ]);

        $observations = app(PassiveHttpAssessmentService::class)->assess($target);

        $this->assertGreaterThan(0, $observations);
        $this->assertSame(1, Http::recorded()->count());
        Http::assertSent(fn (Request $request) => $request->method() === 'HEAD'
            && $request->url() === 'https://8.8.8.8/');
        $this->assertDatabaseHas('assessment_sessions', [
            'target_id' => $target->id,
            'status' => 'Completed',
        ]);
        $this->assertSame('Needs Review', Finding::query()->value('status'));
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
