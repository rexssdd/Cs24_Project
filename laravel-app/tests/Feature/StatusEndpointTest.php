<?php

namespace Tests\Feature;

use Illuminate\Foundation\Testing\RefreshDatabase;
use Tests\TestCase;

class StatusEndpointTest extends TestCase
{
    use RefreshDatabase;

    public function test_status_endpoint_requires_assessor_authentication(): void
    {
        config(['app.assessor_password' => 'test-password']);

        $this->getJson('/api/status')->assertRedirect(route('login'));
    }

    public function test_status_endpoint_returns_data_after_assessor_authentication(): void
    {
        config(['app.assessor_password' => 'test-password']);

        $this->withSession(['assessor_authenticated' => true])
            ->getJson('/api/status')
            ->assertOk()
            ->assertJsonStructure(['status', 'targets', 'findings']);
    }

    public function test_production_routes_fail_closed_without_an_assessor_password(): void
    {
        config([
            'app.env' => 'production',
            'app.assessor_password' => null,
        ]);

        $this->get('/targets')->assertStatus(503);
    }
}
