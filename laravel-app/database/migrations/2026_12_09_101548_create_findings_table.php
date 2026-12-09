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
        Schema::create('findings', function (Blueprint $table) {
            $table->id();
            $table->foreignId('target_id')->constrained()->cascadeOnDelete();
            $table->string('title');
            $table->string('affected_component');
            $table->string('category');
            $table->string('severity');
            $table->string('status')->default('Needs Review');
            $table->text('evidence');
            $table->text('ai_interpretation')->nullable();
            $table->text('reproduction_notes')->nullable();
            $table->text('remediation')->nullable();
            $table->text('justification')->nullable();
            $table->string('source');
            $table->timestamps();
        });
    }

    /**
     * Reverse the migrations.
     */
    public function down(): void
    {
        Schema::dropIfExists('findings');
    }
};
