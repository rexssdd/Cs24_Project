<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\HasMany;

class Target extends Model
{
    public const LOCAL_DEMO_PORTS = [3000, 5000, 5173, 8000, 8080];

    public function portChecks(): HasMany
    {
        return $this->sessions()->where('name', AssessmentSession::PORT_CHECK_NAME);
    }

    public function zapScans(): HasMany
    {
        return $this->sessions()->where('name', AssessmentSession::ZAP_BASELINE_NAME);
    }

    protected $fillable = [
        'name', 'url', 'host', 'permitted_ports', 'authorization_ref',
        'owner_approval_ref', 'module_boundaries', 'scope_exclusions',
        'assessment_notes', 'active', 'is_demo',
    ];

    protected function casts(): array
    {
        return ['active' => 'boolean', 'is_demo' => 'boolean', 'assessment_advisory' => 'array'];
    }

    public function hasRecordedAuthorization(): bool
    {
        return $this->active && filled($this->authorization_ref) && filled($this->owner_approval_ref);
    }

    public function permitsPort(int $port): bool
    {
        return in_array((string) $port, preg_split('/\s*,\s*/', trim((string) $this->permitted_ports)), true);
    }

    public function isLocalHttpDemo(): bool
    {
        $parts = parse_url($this->url);

        return app()->environment('local')
            && ($parts['scheme'] ?? '') === 'http'
            && ($parts['host'] ?? '') === '127.0.0.1'
            && in_array($parts['port'] ?? null, self::LOCAL_DEMO_PORTS, true);
    }

    public function matchesHost(string $host): bool
    {
        return strcasecmp(rtrim(trim($host, '[]'), '.'), rtrim(trim($this->host, '[]'), '.')) === 0;
    }

    public function permitsOrigin(string $url): bool
    {
        $base = parse_url($this->url);
        $parts = parse_url($url);
        $scheme = strtolower($parts['scheme'] ?? '');

        return in_array($scheme, ['http', 'https'], true)
            && $scheme === strtolower($base['scheme'] ?? '')
            && $this->matchesHost($parts['host'] ?? '')
            && ! isset($parts['user']) && ! isset($parts['pass'])
            && $this->permitsPort($parts['port'] ?? ($scheme === 'https' ? 443 : 80));
    }

    public function permitsUrl(string $url): bool
    {
        if (! $this->permitsOrigin($url)) {
            return false;
        }

        $parts = parse_url($url);
        $base = parse_url($this->url);
        $path = rawurldecode($parts['path'] ?? '/');
        if (preg_match('~(?:^|/)\.{1,2}(?:/|$)|[\\\\%\x00-\x1F]~', $path)
            || ! $this->isUnderPath($path, rawurldecode($base['path'] ?? '/'))) {
            return false;
        }

        foreach (preg_split('/\R/', (string) $this->scope_exclusions) as $rule) {
            $rule = trim($rule);
            $excluded = parse_url($rule);
            if (((isset($excluded['host']) && $this->matchesHost($excluded['host'])) || str_starts_with($rule, '/'))
                && $this->isUnderPath($path, rawurldecode($excluded['path'] ?? '/'))) {
                return false;
            }
        }

        return true;
    }

    private function isUnderPath(string $path, string $boundary): bool
    {
        $boundary = rtrim($boundary, '/');

        return $path === $boundary || str_starts_with($path, $boundary.'/');
    }

    public function findings()
    {
        return $this->hasMany(Finding::class);
    }

    public function sessions()
    {
        return $this->hasMany(AssessmentSession::class);
    }

    public function connectionChecks(): HasMany
    {
        return $this->sessions()->where('name', AssessmentSession::CONNECTION_CHECK_NAME);
    }
}
