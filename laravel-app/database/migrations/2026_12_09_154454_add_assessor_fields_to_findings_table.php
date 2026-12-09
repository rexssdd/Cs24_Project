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
        Schema::table('findings', function (Blueprint $table) {
            $table->string('affected_url')->nullable()->after('affected_component');
            $table->string('assessor_name')->nullable()->after('justification');
            $table->timestamp('verified_at')->nullable()->after('assessor_name');
        });
    }

    /**
     * Reverse the migrations.
     */
    public function down(): void
    {
        Schema::table('findings', function (Blueprint $table) {
            $table->dropColumn(['affected_url', 'assessor_name', 'verified_at']);
        });
    }
};
