<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    /**
     * Run the migrations.
     */
    public function up(): void
    {
        Schema::table('targets', function (Blueprint $table) {
            $table->string('owner_approval_ref')->nullable()->after('authorization_ref');
            $table->text('scope_exclusions')->nullable()->after('module_boundaries');
            $table->text('assessment_notes')->nullable()->after('scope_exclusions');
        });
    }

    /**
     * Reverse the migrations.
     */
    public function down(): void
    {
        Schema::table('targets', function (Blueprint $table) {
            $table->dropColumn(['owner_approval_ref', 'scope_exclusions', 'assessment_notes']);
        });
    }
};
