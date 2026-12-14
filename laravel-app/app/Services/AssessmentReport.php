<?php

namespace App\Services;

use App\Models\Finding;
use App\Models\Target;
use Illuminate\Database\Eloquent\Collection;

class AssessmentReport
{
    public function confirmedByPriority(Collection $findings): Collection
    {
        return $findings->where('status', 'Confirmed')
            ->sortBy(fn (Finding $finding) => array_flip(Finding::SEVERITIES)[$finding->severity] ?? count(Finding::SEVERITIES))
            ->values();
    }

    public function metrics(Collection $findings): array
    {
        $confirmed = $this->confirmedByPriority($findings);
        $byCategory = $confirmed->countBy(fn (Finding $finding) => in_array($finding->category, Finding::CATEGORIES, true)
            ? $finding->category
            : 'Other');

        return [
            'confirmed' => $confirmed->count(),
            'pending' => $findings->where('status', 'Needs Review')->count(),
            'rejected' => $findings->where('status', 'Rejected')->count(),
            'confirmed_by_severity' => array_replace(array_fill_keys(Finding::SEVERITIES, 0), $confirmed->countBy('severity')->only(Finding::SEVERITIES)->all()),
            'confirmed_by_category' => $byCategory->all(),
        ];
    }

    public function fingerprint(Target $target, Collection $findings): string
    {
        $scope = $target->only(['id', 'url', 'permitted_ports', 'module_boundaries', 'scope_exclusions', 'is_demo']);
        $reviews = $findings->sortBy('id')->map(fn (Finding $finding) => $finding->only([
            'id', 'title', 'category', 'severity', 'status', 'evidence', 'remediation', 'justification',
        ]))->values()->all();

        return hash('sha256', serialize([$scope, $reviews]));
    }
}
