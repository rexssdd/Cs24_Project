<?php

namespace Database\Seeders;

use App\Models\AssessmentSession;
use App\Models\Finding;
use App\Models\Target;
use App\Models\User;
use App\Models\VerificationHistory;
use Illuminate\Database\Console\Seeds\WithoutModelEvents;
use Illuminate\Database\Seeder;

class DatabaseSeeder extends Seeder
{
    use WithoutModelEvents;

    /**
     * Seed the application's database.
     */
    public function run(): void
    {
        User::updateOrCreate(
            ['email' => 'demo@coolmaster.local'],
            [
                'name' => 'CoolMaster Demo Assessor',
                'password' => bcrypt('demo-assessor-not-for-production'),
            ],
        );

        $target = Target::updateOrCreate(
            ['name' => 'CoolMaster Demo Laboratory'],
            [
                'url' => 'https://coolmaster-lab.example/',
                'host' => 'coolmaster-lab.example',
                'permitted_ports' => '443',
                'authorization_ref' => 'DEMO-AUTHORIZATION-2026-001',
                'owner_approval_ref' => 'DEMO-INSTRUCTOR-APPROVAL-001',
                'module_boundaries' => 'Booking, Authentication, Technician assignment, Inventory, Customer records, Reports and analytics',
                'scope_exclusions' => 'Public internet, production customer records, denial-of-service testing, destructive exploitation',
                'assessment_notes' => 'Synthetic demonstration data only. Dedicated demo accounts must be used.',
                'is_demo' => true,
                'active' => true,
            ],
        );

        AssessmentSession::updateOrCreate([
            'target_id' => $target->id,
            'name' => 'Demo passive HTTPS posture check',
        ], [
            'methodology' => 'Synthetic demo record: one authorized HTTPS HEAD request was planned; response security headers were reviewed without crawling or attack payloads.',
            'status' => 'Completed',
        ]);
        AssessmentSession::updateOrCreate([
            'target_id' => $target->id,
            'name' => 'Demo OWASP ZAP evidence import',
        ], [
            'methodology' => 'Synthetic demo record: sanitized OWASP ZAP JSON alerts were imported for dashboard and report demonstration.',
            'status' => 'Completed',
        ]);
        AssessmentSession::updateOrCreate([
            'target_id' => $target->id,
            'name' => 'Demo Nmap evidence import',
        ], [
            'methodology' => 'Synthetic demo record: authorized Nmap normal output was imported; open services remain observations pending assessor review.',
            'status' => 'Completed',
        ]);

        $demoFindings = [
            [
                'title' => 'Missing security header on booking response',
                'affected_component' => 'Six-step booking workflow',
                'affected_url' => '/booking/step/1',
                'category' => 'Security Configuration',
                'severity' => 'Medium',
                'status' => 'Confirmed',
                'evidence' => 'Synthetic demo evidence: HTTP 200 response omitted Content-Security-Policy.',
                'ai_interpretation' => 'Advisory only: the response may lack a browser security policy and should be verified on the deployed route.',
                'reproduction_notes' => 'With a dedicated demo account, request the in-scope booking route and inspect response headers.',
                'remediation' => 'Configure a restrictive Content-Security-Policy for CoolMaster booking responses and validate it in staging.',
                'justification' => 'Confirmed from the synthetic demo header response by the designated assessor.',
                'assessor_name' => 'Demo Assessor',
                'source' => 'Passive HTTP',
            ],
            [
                'title' => 'Candidate technician role authorization issue',
                'affected_component' => 'Technician assignment',
                'affected_url' => '/admin/assign-technician',
                'category' => 'Access Control',
                'severity' => 'High',
                'status' => 'Needs Review',
                'evidence' => 'Synthetic demo evidence: a technician account received a response from an administrative assignment route.',
                'ai_interpretation' => 'Advisory only: the response may indicate inconsistent server-side role enforcement; verify with dedicated roles.',
                'reproduction_notes' => 'Use synthetic technician and manager accounts to compare the assignment endpoint.',
                'remediation' => 'Enforce server-side role checks and verify technician assignment ownership and permissions.',
                'justification' => null,
                'assessor_name' => null,
                'source' => 'OWASP ZAP',
            ],
            [
                'title' => 'Potential inventory negative-stock behavior',
                'affected_component' => 'Inventory management',
                'affected_url' => '/inventory/usage',
                'category' => 'Business Logic',
                'severity' => 'High',
                'status' => 'Needs Review',
                'evidence' => 'Synthetic demo evidence: repeated stock deduction records could produce a negative test quantity.',
                'ai_interpretation' => 'Advisory only: the evidence suggests a business-rule concern that requires end-to-end workflow verification.',
                'reproduction_notes' => 'With synthetic stock, submit one valid and one duplicate parts-usage transaction.',
                'remediation' => 'Use database transactions, reserve stock atomically, and reject usage that exceeds available quantity.',
                'justification' => null,
                'assessor_name' => null,
                'source' => 'Manual',
            ],
            [
                'title' => 'Session cookie lacks defensive attributes',
                'affected_component' => 'Owner and manager login',
                'affected_url' => '/login',
                'category' => 'Session Management',
                'severity' => 'Medium',
                'status' => 'Confirmed',
                'evidence' => 'Synthetic demo evidence: the login response session cookie omitted a recommended defensive attribute.',
                'ai_interpretation' => 'Advisory only: this may affect cookie handling and requires application configuration review.',
                'reproduction_notes' => 'Authenticate with a dedicated demo account and inspect the Set-Cookie response.',
                'remediation' => 'Set Secure, HttpOnly, and an appropriate SameSite policy on CoolMaster session cookies.',
                'justification' => 'Confirmed by comparing the synthetic demo login response with the session configuration.',
                'assessor_name' => 'Demo Assessor',
                'source' => 'OWASP ZAP',
            ],
            [
                'title' => 'Nmap observed HTTPS service',
                'affected_component' => 'Host service',
                'affected_url' => null,
                'category' => 'Security Configuration',
                'severity' => 'Informational',
                'status' => 'Needs Review',
                'evidence' => 'Synthetic demo evidence: 443/tcp open https.',
                'ai_interpretation' => 'Advisory only: an open HTTPS port is an observation, not a confirmed vulnerability.',
                'reproduction_notes' => 'Verify that TCP 443 is explicitly included in the approved scope.',
                'remediation' => 'Keep only required services exposed, maintain supported TLS settings, and monitor the endpoint.',
                'justification' => null,
                'assessor_name' => null,
                'source' => 'Nmap',
            ],
            [
                'title' => 'Customer record report includes extra fields',
                'affected_component' => 'Reports and analytics',
                'affected_url' => '/reports/customer-summary',
                'category' => 'Information Disclosure',
                'severity' => 'High',
                'status' => 'Rejected',
                'evidence' => 'Synthetic demo evidence: a report contained fields that appeared sensitive during initial review.',
                'ai_interpretation' => 'Advisory only: sample fields require role and data-source verification before classification.',
                'reproduction_notes' => 'Review the synthetic report using manager and technician roles.',
                'remediation' => 'Apply least-privilege report fields and authorization checks for customer data.',
                'justification' => 'Rejected after verifying that the synthetic fields are approved demonstration placeholders.',
                'assessor_name' => 'Demo Assessor',
                'source' => 'Manual',
            ],
            [
                'title' => 'Invalid booking input has a verbose error',
                'affected_component' => 'Booking forms',
                'affected_url' => '/booking/submit',
                'category' => 'Input Validation',
                'severity' => 'Low',
                'status' => 'Confirmed',
                'evidence' => 'Synthetic demo evidence: invalid booking input returned an implementation-oriented error message.',
                'ai_interpretation' => 'Advisory only: verbose errors may disclose implementation details and should be checked across routes.',
                'reproduction_notes' => 'Submit a malformed synthetic booking value with a dedicated demo account.',
                'remediation' => 'Use generic client-facing errors, preserve detailed logs server-side, and validate all booking fields.',
                'justification' => 'Confirmed as a low-risk information disclosure in the synthetic booking test.',
                'assessor_name' => 'Demo Assessor',
                'source' => 'Manual',
            ],
            [
                'title' => 'Logout does not immediately invalidate server session',
                'affected_component' => 'Owner and manager authentication',
                'affected_url' => '/logout',
                'category' => 'Session Management',
                'severity' => 'High',
                'status' => 'Needs Review',
                'evidence' => 'Synthetic demo evidence: a retained session identifier still reached a protected route after logout.',
                'ai_interpretation' => 'Advisory only: this may indicate incomplete server-side session invalidation; validate in a controlled environment.',
                'reproduction_notes' => 'Log out a dedicated demo account, preserve the prior cookie locally, and request one protected route.',
                'remediation' => 'Invalidate the server session, rotate identifiers on login and logout, and reject retained session identifiers.',
                'justification' => null,
                'assessor_name' => null,
                'source' => 'Manual',
            ],
        ];

        foreach ($demoFindings as $data) {
            $finding = Finding::updateOrCreate([
                'target_id' => $target->id,
                'title' => $data['title'],
            ], [
                ...$data,
                'target_id' => $target->id,
                'verified_at' => in_array($data['status'], ['Confirmed', 'Rejected'], true) ? now() : null,
            ]);

            if (in_array($finding->status, ['Confirmed', 'Rejected'], true) && ! VerificationHistory::where('finding_id', $finding->id)->exists()) {
                VerificationHistory::create([
                    'finding_id' => $finding->id,
                    'previous_status' => 'Needs Review',
                    'status' => $finding->status,
                    'previous_severity' => $finding->severity,
                    'severity' => $finding->severity,
                    'justification' => $finding->justification,
                    'assessor_name' => $finding->assessor_name,
                ]);
            }
        }
    }
}
