<?php

namespace App\Services;

use App\Models\Target;
use InvalidArgumentException;

class AssessmentEvidenceImporter
{
    public function __construct(private DataSanitizer $sanitizer) {}

    public function zap(Target $target, string $raw): array
    {
        $report = json_decode($raw, true);
        if (! is_array($report)) {
            throw new InvalidArgumentException('Upload a valid ZAP JSON report.');
        }

        $alerts = $report;
        if (! array_is_list($report)) {
            $sites = $report['site'] ?? null;
            if (! is_array($sites) || $sites === [] || ! array_is_list($sites)) {
                throw new InvalidArgumentException('The ZAP report needs a site list or a list of alerts with URLs.');
            }
            $alerts = [];
            foreach ($sites as $site) {
                if (! is_string($site['@name'] ?? null) || ! $target->permitsOrigin($site['@name'])
                    || ! is_array($site['alerts'] ?? null)) {
                    throw new InvalidArgumentException('The ZAP report contains a site outside the approved scope or missing alert data.');
                }
                foreach ($site['alerts'] as $alert) {
                    $alerts[] = $alert;
                }
            }
        }

        $rows = [];
        foreach ($alerts as $alert) {
            $title = $alert['name'] ?? $alert['alert'] ?? null;
            $instances = $alert['instances'] ?? [$alert];
            if (! is_string($title) || trim($title) === '' || ! is_array($instances) || $instances === []) {
                throw new InvalidArgumentException('Every ZAP alert needs a name and an affected URL.');
            }
            foreach ($instances as $instance) {
                $url = $instance['uri'] ?? $alert['uri'] ?? null;
                if (! is_string($url) || ! $target->permitsUrl($url)) {
                    throw new InvalidArgumentException('The ZAP report contains a URL outside the approved scope.');
                }
                $endpoint = mb_substr($this->sanitizer->redact(preg_split('/[?#]/', $url, 2)[0]), 0, 255);
                $method = strtoupper((string) (is_string($instance['method'] ?? null) ? $instance['method'] : ''));
                $confidence = is_string($alert['confidence'] ?? null) && ctype_digit($alert['confidence']) ? $alert['confidence'] : null;
                $findingTitle = mb_substr($this->sanitizer->redact($title), 0, 255);
                $details = [
                    "ZAP alert: {$findingTitle}",
                    'Endpoint: '.(preg_match('/^[A-Z]{3,10}$/D', $method) ? "{$method} " : '').$endpoint,
                ];
                if ($confidence !== null) {
                    $details[] = 'ZAP confidence code: '.mb_substr($confidence, 0, 10);
                }
                $row = [
                    'title' => $findingTitle,
                    'affected_component' => $endpoint,
                    'affected_url' => $endpoint,
                    'evidence' => implode("\n", $details),
                ];
                $rows[hash('sha256', serialize($row))] = $row;
            }
        }

        return array_values($rows);
    }

    public function nmap(Target $target, string $raw): array
    {
        $recognized = false;
        $hostInScope = false;
        $rows = [];
        foreach (preg_split('/\R/', $raw) as $line) {
            if (preg_match('/^Nmap scan report for (\S+)(?: \(([^)]+)\))?\s*$/', $line, $matches)) {
                $recognized = true;
                $ip = $matches[2] ?? $matches[1];
                $hostInScope = $target->matchesHost($matches[1])
                    || (filter_var(trim($target->host, '[]'), FILTER_VALIDATE_IP) && $target->matchesHost($ip));
                if (! $hostInScope) {
                    throw new InvalidArgumentException('The Nmap report contains a host outside the approved scope.');
                }

                continue;
            }
            if (! preg_match('~^(\d{1,5})/tcp\s+open\s+([A-Za-z0-9._?+-]{1,100})(?:\s|$)~', $line, $matches)) {
                continue;
            }
            $port = (int) $matches[1];
            if (! $hostInScope || ! $target->permitsPort($port)) {
                throw new InvalidArgumentException('The Nmap report contains an open port outside the approved scope or without a host header.');
            }
            $service = $matches[2];
            $rows[$port] = [
                'title' => "Open TCP service on port {$port}",
                'affected_component' => mb_substr("{$target->host}:{$port}", 0, 255),
                'affected_url' => null,
                'evidence' => "{$target->host} | {$port}/tcp open {$service}",
            ];
        }

        if (! $recognized) {
            throw new InvalidArgumentException('Upload Nmap normal text output containing a scan report host header.');
        }

        return array_values($rows);
    }
}
