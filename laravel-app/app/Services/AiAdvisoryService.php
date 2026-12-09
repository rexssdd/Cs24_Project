<?php

namespace App\Services;

use Illuminate\Support\Facades\Http;

class AiAdvisoryService
{
    public function __construct(private DataSanitizer $sanitizer)
    {
    }

    public function draft(string $title, string $evidence, string $category, string $component): array
    {
        $evidence = $this->sanitizer->redact($evidence);
        $key = env('OPENAI_API_KEY');

        if ($key) {
            try {
                $response = Http::timeout(20)
                    ->withToken($key)
                    ->post('https://api.openai.com/v1/chat/completions', [
                        'model' => env('OPENAI_MODEL', 'gpt-4o-mini'),
                        'temperature' => 0.1,
                        'messages' => [
                            ['role' => 'system', 'content' => 'Return valid JSON only. Never confirm exploitability.'],
                            ['role' => 'user', 'content' => "Authorized security assessment context.\nTitle: {$title}\nCategory: {$category}\nComponent: {$component}\nSanitized evidence: {$evidence}\nReturn interpretation, remediation, and severity (Low, Medium, High, or Critical)."],
                        ],
                    ]);

                if ($response->successful()) {
                    $content = $response->json('choices.0.message.content');
                    $parsed = json_decode((string) $content, true);
                    if (is_array($parsed)) {
                        $severity = in_array($parsed['severity'] ?? '', ['Low', 'Medium', 'High', 'Critical'], true)
                            ? $parsed['severity']
                            : 'Medium';
                        return [
                            'interpretation' => $this->sanitizer->redact($parsed['interpretation'] ?? ''),
                            'remediation' => $this->sanitizer->redact($parsed['remediation'] ?? ''),
                            'severity' => $severity,
                        ];
                    }
                }
            } catch (\Throwable) {
            }
        }

        $combined = strtolower($title.' '.$evidence);
        if (str_contains($combined, 'header')) {
            return ['interpretation' => 'The response lacks or misconfigures a browser security header.', 'remediation' => 'Enable and validate the relevant HTTP security headers for this CoolMaster route.', 'severity' => 'Medium'];
        }
        if (str_contains($combined, 'access') || str_contains($combined, 'authorization')) {
            return ['interpretation' => 'The evidence suggests a possible authorization boundary issue that requires role-based verification.', 'remediation' => 'Enforce server-side role and ownership checks for owner, manager, technician, and customer operations.', 'severity' => 'High'];
        }
        if (str_contains($combined, 'injection') || str_contains($combined, 'input')) {
            return ['interpretation' => 'The finding may indicate unsafe handling of booking, customer, or inventory input.', 'remediation' => 'Use parameterized queries, strict allowlists, server-side validation, and context-safe encoding.', 'severity' => 'High'];
        }
        if (str_contains($combined, 'cookie') || str_contains($combined, 'session')) {
            return ['interpretation' => 'Session or cookie behavior may expose authenticated state.', 'remediation' => 'Use Secure, HttpOnly, and SameSite cookies and invalidate sessions on logout.', 'severity' => 'High'];
        }
        return [
            'interpretation' => 'The observed evidence may indicate a weakness in '.($component ?: 'the affected component').', but it requires manual verification.',
            'remediation' => 'Review the affected workflow, collect reproducible evidence, and apply the appropriate secure control.',
            'severity' => 'Medium',
        ];
    }
}
