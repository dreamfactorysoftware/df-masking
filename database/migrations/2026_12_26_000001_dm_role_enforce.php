<?php

use DreamFactory\Core\Masking\Support\PolicyVersion;
use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

/**
 * Additive: masking for single roles, and who and what stands behind a setting.
 *
 *  - dm_role_access.enforce: the role is masked in every mode, also Off and Preview;
 *  - dm_role_access.set_by_turn_on: the role's real-value access was chosen while turning masking
 *    on, so it can be taken back with it;
 *  - dm_role_access.scope_before_turn_on: the scope of the access it had before, when it had one;
 *  - dm_scan.triggered_by_id: the user who started a scan (the name is in triggered_by).
 *
 * Each column is looked for on its own, so a run that stopped half way can be repeated.
 */
return new class extends Migration {
    private const FLAGS = ['enforce', 'set_by_turn_on'];

    public function up(): void
    {
        foreach (self::FLAGS as $column) {
            if (Schema::hasTable('dm_role_access') && !Schema::hasColumn('dm_role_access', $column)) {
                Schema::table('dm_role_access', function (Blueprint $t) use ($column) {
                    $t->boolean($column)->default(false);
                });
            }
        }
        if (Schema::hasTable('dm_role_access') && !Schema::hasColumn('dm_role_access', 'scope_before_turn_on')) {
            Schema::table('dm_role_access', function (Blueprint $t) {
                $t->string('scope_before_turn_on', 24)->nullable();
            });
        }
        if (Schema::hasTable('dm_scan') && !Schema::hasColumn('dm_scan', 'triggered_by_id')) {
            Schema::table('dm_scan', function (Blueprint $t) {
                $t->unsignedInteger('triggered_by_id')->nullable();
            });
        }
        PolicyVersion::bump();
    }

    public function down(): void
    {
        foreach (['dm_role_access' => [...self::FLAGS, 'scope_before_turn_on'], 'dm_scan' => ['triggered_by_id']] as $table => $columns) {
            foreach ($columns as $column) {
                if (Schema::hasTable($table) && Schema::hasColumn($table, $column)) {
                    Schema::table($table, function (Blueprint $t) use ($column) {
                        $t->dropColumn($column);
                    });
                }
            }
        }
        PolicyVersion::bump();
    }
};
