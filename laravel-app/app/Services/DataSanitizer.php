<?php

namespace App\Services;

class DataSanitizer
{
    public function redact(?string $value): string
    {
        $value = $value ?? '';
        $value = preg_replace('/(?i)\b(?:password|passwd|secret|token|cookie|authorization)\b\s*[:=]\s*[^\s,;]+/', '[REDACTED_CREDENTIAL]', $value);
        $value = preg_replace('/(?i)\bbearer\s+[A-Za-z0-9._~+\/=-]+/', '[REDACTED_CREDENTIAL]', $value);
        $value = preg_replace('/(?i)\b(?:set-cookie|cookie)\s*:\s*[^\r\n]+/', '[REDACTED_CREDENTIAL]', $value);
        $value = preg_replace('/(?i)\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/', '[REDACTED_EMAIL]', $value);
        $value = preg_replace('/(?i)(?:\b09\d{9}\b|\b\+63\d{9,10}\b)/', '[REDACTED_PHONE]', $value);

        return $value;
    }
}
