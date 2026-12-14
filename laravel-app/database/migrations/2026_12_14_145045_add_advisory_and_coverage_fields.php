<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    /**
     * Run the migrations.
     */
    public function up(): void
    {
        Schema::table('findings', function (Blueprint $table) {
            $table->json('ai_advisory')->nullable();
        });
        Schema::table('targets', function (Blueprint $table) {
            $table->json('assessment_advisory')->nullable();
            $table->boolean('is_demo')->default(false);
        });
        Schema::table('assessment_sessions', function (Blueprint $table) {
            $table->string('category', 100)->nullable();
            $table->text('evidence')->nullable();
        });

        DB::table('targets')->where('host', 'coolmaster-lab.example')->update(['is_demo' => true]);
    }

    /**
     * Reverse the migrations.
     */
    public function down(): void
    {
        Schema::table('assessment_sessions', function (Blueprint $table) {
            $table->dropColumn(['category', 'evidence']);
        });
        Schema::table('targets', function (Blueprint $table) {
            $table->dropColumn(['assessment_advisory', 'is_demo']);
        });
        Schema::table('findings', function (Blueprint $table) {
            $table->dropColumn('ai_advisory');
        });
    }
};
