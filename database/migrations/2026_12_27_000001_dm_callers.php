<?php

use DreamFactory\Core\Masking\Support\PolicyVersion;
use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

/**
 * Additive: masked or real for every caller, and the format of a single column.
 *
 *  - dm_role_access.enforce_ai: AI sessions of the role are masked in every mode;
 *  - dm_role_access.apply_always: masking applies to the role in every mode as it does in mode On,
 *    with the real-value access the role has;
 *  - dm_column.mask_format: the format of this column, null for the one of its class;
 *  - dm_column.key_kind, key_ref: 'primary' or 'foreign', and what a foreign key points to
 *    (table.column), as the last scan saw it.
 *
 * Existing rows get false and null: nobody sees anything else than before. Each column is looked
 * for on its own, so a run that stopped half way can be repeated.
 */
return new class extends Migration {
    private const FLAGS = ['enforce_ai', 'apply_always'];
    private const TEXTS = ['mask_format' => 16, 'key_kind' => 16, 'key_ref' => 255];

    public function up(): void
    {
        foreach (self::FLAGS as $column) {
            if (Schema::hasTable('dm_role_access') && !Schema::hasColumn('dm_role_access', $column)) {
                Schema::table('dm_role_access', function (Blueprint $t) use ($column) {
                    $t->boolean($column)->default(false);
                });
            }
        }
        foreach (self::TEXTS as $column => $length) {
            if (Schema::hasTable('dm_column') && !Schema::hasColumn('dm_column', $column)) {
                Schema::table('dm_column', function (Blueprint $t) use ($column, $length) {
                    $t->string($column, $length)->nullable();
                });
            }
        }
        PolicyVersion::bump();
    }

    public function down(): void
    {
        foreach (['dm_role_access' => self::FLAGS, 'dm_column' => array_keys(self::TEXTS)] as $table => $columns) {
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
