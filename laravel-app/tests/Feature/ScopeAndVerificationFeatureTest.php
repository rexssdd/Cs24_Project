<?php

namespace Tests\Feature;

use App\Models\Finding;
use App\Models\Target;
use App\Models\VerificationHistory;
use Database\Seeders\DatabaseSeeder;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Tests\TestCase;

class ScopeAndVerificationFeatureTest extends TestCase
{
    use RefreshDatabase;

    public function test_database_seeder_creates_demo_assessment_data(): void
    {
        $this->seed(DatabaseSeeder::class);

        $this->assertDatabaseHas('targets', [
            'name' => 'CoolMaster Demo Laboratory',
            'authorization_ref' => 'DEMO-AUTHORIZATION-2026-001',
        ]);
        $this->assertDatabaseCount('assessment_sessions', 3);
        $this->assertDatabaseCount('findings', 8);
        $this->assertDatabaseCount('verification_histories', 4);
    }

    public function test_authorized_target_registration_preserves_scope_metadata(): void
    {
        $response = $this->withSession(['assessor_authenticated' => true])->post(route('targets.store'), [
            'name' => 'CoolMaster laboratory',
            'url' => 'https://coolmaster.local/',
            'permitted_ports' => '443',
            'authorization_ref' => 'LAB-AUTH-001',
            'owner_approval_ref' => 'OWNER-APPROVAL-001',
            'module_boundaries' => 'Booking, inventory, customer records',
            'scope_exclusions' => 'Production customer data',
            'assessment_notes' => 'Synthetic test accounts only',
        ]);

        $response->assertRedirect(route('targets.index'));
        $this->assertDatabaseHas('targets', [
            'name' => 'CoolMaster laboratory',
            'authorization_ref' => 'LAB-AUTH-001',
            'owner_approval_ref' => 'OWNER-APPROVAL-001',
        ]);
    }

    public function test_finding_verification_records_history(): void
    {
        $target = Target::create([
            'name' => 'CoolMaster laboratory',
            'url' => 'https://coolmaster.local/',
            'host' => 'coolmaster.local',
            'permitted_ports' => '443',
            'authorization_ref' => 'LAB-AUTH-001',
            'owner_approval_ref' => 'OWNER-APPROVAL-001',
            'module_boundaries' => 'Booking',
            'scope_exclusions' => 'Production data',
            'assessment_notes' => 'Synthetic accounts',
            'active' => true,
        ]);
        $finding = Finding::create([
            'target_id' => $target->id,
            'title' => 'Candidate booking issue',
            'affected_component' => 'Booking',
            'category' => 'Business Logic',
            'severity' => 'Medium',
            'status' => 'Needs Review',
            'evidence' => 'Sanitized observation',
            'source' => 'Manual',
        ]);

        $this->withSession(['assessor_authenticated' => true])
            ->put(route('findings.update', $finding), [
                'status' => 'Confirmed',
                'severity' => 'High',
                'justification' => 'The assessor reproduced the issue with a synthetic account.',
                'remediation' => 'Add a server-side booking status authorization check.',
                'assessor_name' => 'Test Assessor',
            ])
            ->assertRedirect(route('findings.show', $finding));

        $this->assertDatabaseHas('verification_histories', [
            'finding_id' => $finding->id,
            'previous_status' => 'Needs Review',
            'status' => 'Confirmed',
            'previous_severity' => 'Medium',
            'severity' => 'High',
            'assessor_name' => 'Test Assessor',
        ]);
        $this->assertSame(1, VerificationHistory::where('finding_id', $finding->id)->count());
    }
}
