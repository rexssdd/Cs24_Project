<?php

namespace Tests\Feature;

use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\Http;
use PHPUnit\Framework\Attributes\TestWith;
use Tests\TestCase;

class AiAdvisoryServiceTest extends TestCase
{
    private const GROQ_ENDPOINT = 'https://api.groq.com/openai/v1/chat/completions';

    public function test_finding_draft_uses_groq_with_redacted_evidence(): void
    {
        config([
            'app.assessor_password' => 'assessor-test-password',
            'services.groq.key' => 'fake-groq-key',
            'services.groq.model' => 'openai/gpt-oss-120b',
        ]);
        Http::preventStrayRequests();
        Http::fake([
            self::GROQ_ENDPOINT => Http::response([
                'choices' => [['message' => ['content' => json_encode([
                    'interpretation' => 'The observed response is missing a browser security header.',
                    'remediation' => 'Configure the Content-Security-Policy header.',
                    'severity' => 'Low',
                ])]]],
            ]),
        ]);

        $this->withSession(['assessor_authenticated' => true])
            ->postJson('/ai/draft', [
                'title' => 'Missing Content-Security-Policy',
                'evidence' => 'HTTP 200; password=synthetic-password',
                'approved_excerpt' => '1',
            ])
            ->assertOk()
            ->assertJson([
                'interpretation' => 'The observed response is missing a browser security header.',
                'remediation' => 'Configure the Content-Security-Policy header.',
                'severity' => 'Low',
            ]);

        Http::assertSent(function (Request $request): bool {
            $payload = $request->data();
            $prompt = $payload['messages'][1]['content'];

            return $request->url() === self::GROQ_ENDPOINT
                && $request->method() === 'POST'
                && $request->hasHeader('Authorization', 'Bearer fake-groq-key')
                && $payload['model'] === 'openai/gpt-oss-120b'
                && $payload['response_format'] === ['type' => 'json_object']
                && str_contains($prompt, 'HTTP 200; [REDACTED_CREDENTIAL]')
                && ! str_contains($prompt, 'synthetic-password');
        });
    }

    #[TestWith([429, ['error' => ['message' => 'Rate limited']]])]
    #[TestWith([200, ['choices' => [['message' => ['content' => '{"interpretation":[],"remediation":"Fix"}']]]]])]
    public function test_finding_draft_uses_local_advisory_when_groq_response_is_unusable(int $status, array $response): void
    {
        config(['services.groq.key' => 'fake-groq-key']);
        Http::preventStrayRequests();
        Http::fake([self::GROQ_ENDPOINT => Http::response($response, $status)]);

        $this->withSession(['assessor_authenticated' => true])
            ->postJson('/ai/draft', ['title' => 'Missing security header', 'approved_excerpt' => '1'])
            ->assertOk()
            ->assertJsonPath('remediation', 'Enable and validate the relevant HTTP security headers for this CoolMaster route.');

        Http::assertSentCount(1);
    }

    public function test_finding_draft_without_a_groq_key_stays_local(): void
    {
        config(['services.groq.key' => null]);
        Http::preventStrayRequests();
        Http::fake([self::GROQ_ENDPOINT => Http::failedConnection()]);

        $this->withSession(['assessor_authenticated' => true])
            ->postJson('/ai/draft', ['title' => 'Missing security header', 'approved_excerpt' => '1'])
            ->assertOk()
            ->assertJsonPath('remediation', 'Enable and validate the relevant HTTP security headers for this CoolMaster route.');

        Http::assertNothingSent();
    }
}
