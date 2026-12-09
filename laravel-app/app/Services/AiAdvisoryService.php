<?php

namespace App\Services;

use Illuminate\Support\Facades\Http;

class AiAdvisoryService
{
    public function __construct(private DataSanitizer $sanitizer) {}

    public function draft(string $title, string $evidence, string $category, string $component): array
    {
        $evidence = $this->sanitizer->redact($evidence);
        $title = $this->sanitizer->redact($title);
        $category = $this->sanitizer->redact($category);
        $component = $this->sanitizer->redact($component);
        $key = env('OPENAI_API_KEY');

        if ($key) {
            try {
                $response = Http::timeout(20)
                    ->withToken($key)
                    ->post('https://api.openai.com/v1/chat/completions', [
                        'model' => env('OPENAI_MODEL', 'gpt-4o-mini'),
                        'temperature' => 0.1,
                        'messages' => [
                            ['role' => 'system', 'content' => 'Return valid JSON only. You are an advisory assistant for an authorized CoolMaster assessment. Use only the supplied evidence; do not invent facts, routes, or impact. Never claim a vulnerability is confirmed or exploitable. Explain uncertainty and give practical defensive remediation.'],
                            ['role' => 'user', 'content' => "Assessment observation.\nTitle: {$title}\nCategory: {$category}\nComponent: {$component}\nSanitized evidence: {$evidence}\nReturn JSON with interpretation, remediation, and severity (Informational, Low, Medium, High, or Critical). Treat the severity as a tentative suggestion for human review."],
                        ],
                    ]);

                if ($response->successful()) {
                    $content = $response->json('choices.0.message.content');
                    $parsed = json_decode((string) $content, true);
                    $interpretation = is_array($parsed)
                        ? trim((string) ($parsed['interpretation'] ?? ''))
                        : '';
                    $remediation = is_array($parsed)
                        ? trim((string) ($parsed['remediation'] ?? ''))
                        : '';
                    if (is_array($parsed) && $interpretation !== '' && $remediation !== '') {
                        $severity = in_array($parsed['severity'] ?? '', ['Informational', 'Low', 'Medium', 'High', 'Critical'], true)
                            ? $parsed['severity']
                            : 'Medium';

                        return [
                            'interpretation' => $this->sanitizer->redact($interpretation),
                            'remediation' => $this->sanitizer->redact($remediation),
                            'severity' => $severity,
                        ];
                    }
                }
            } catch (\Throwable) {
            }
        }

        $combined = strtolower($title.' '.$evidence);
        if (str_contains($combined, 'cookie missing secure attribute') || str_contains($combined, 'missing secure cookie attribute')) {
            return ['interpretation' => 'The HTTPS response set a cookie without the Secure flag. If the site also serves HTTP, a browser may send the cookie over an unencrypted connection; this observation alone does not demonstrate session compromise.', 'remediation' => 'Set Secure on cookies intended only for HTTPS, and ensure the application consistently redirects or rejects HTTP traffic.', 'severity' => 'Low'];
        }
        if (str_contains($combined, 'cookie missing samesite attribute') || str_contains($combined, 'missing samesite cookie attribute')) {
            return ['interpretation' => 'The cookie response did not specify SameSite behavior. This can affect whether browsers attach the cookie to cross-site requests; it does not by itself prove a cross-site request forgery issue.', 'remediation' => 'Set a SameSite policy appropriate to the workflow, and retain server-side CSRF protections for state-changing requests.', 'severity' => 'Low'];
        }
        if (str_contains($combined, 'session cookie missing httponly attribute') || str_contains($combined, 'missing httponly session cookie attribute')) {
            return ['interpretation' => 'A session-like cookie was set without HttpOnly, allowing client-side scripts to read it. This does not prove a script injection flaw exists.', 'remediation' => 'Set HttpOnly on session cookies unless client-side access is explicitly required, and assess script-injection risks separately.', 'severity' => 'Medium'];
        }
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
