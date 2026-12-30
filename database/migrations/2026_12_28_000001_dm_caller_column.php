<?php

use DreamFactory\Core\Masking\Support\PolicyVersion;
use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

/**
 * Additive: what a caller gets for single columns, where it differs from what it gets in general.
 *
 * One row per caller setting (`who`: role:5, role:5:ai, admins, admins:ai) and column. `place` is a
 * digest of service, table and column, so that names compare exactly on every database. `class` is
 * set for a key that is masked only because a key linked to it is: it says what it is masked as.
 *
 * The table starts empty: nobody sees anything else than before.
 */
return new class extends Migration {
    public function up(): void
    {
        if (!Schema::hasTable('dm_caller_column')) {
            Schema::create('dm_caller_column', function (Blueprint $t) {
                $t->bigIncrements('id');
                $t->string('who', 64);
                $t->unsignedInteger('service_id');
                $t->string('table_name', 255);
                $t->string('column_name', 255);
                $t->char('place', 64);
                $t->string('gets', 8);
                $t->string('class', 40)->nullable();
                $t->string('updated_by', 255)->nullable();
                $t->timestamp('updated_at')->nullable();

                $t->unique(['who', 'place'], 'dm_caller_column_who_place_unique');
                $t->index('service_id', 'dm_caller_column_service_index');
                $t->foreign('service_id', 'dm_caller_column_service_fk')->references('id')->on('service')->onDelete('cascade');
            });
        }
        PolicyVersion::bump();
    }

    public function down(): void
    {
        Schema::dropIfExists('dm_caller_column');
        PolicyVersion::bump();
    }
};
