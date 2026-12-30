<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

/**
 * Additive: what belongs to a person's decision about a column.
 *
 *  - dm_column.decided_reason: why a column was marked not sensitive, in the person's words;
 *  - dm_column.scan_result: what the scan says about the column meanwhile (JSON: verdict, class,
 *    score, source), so taking the decision back leads there.
 *
 * Plain nullable columns, no default and no index, so up() and down() are the same on
 * MySQL 5.7+/MariaDB, PostgreSQL, SQL Server and SQLite. Each column is looked for on its own:
 * a run that stopped half way can be repeated.
 */
return new class extends Migration {
    private const TABLE = 'dm_column';

    public function up(): void
    {
        if (!Schema::hasTable(self::TABLE)) {
            return;
        }
        if (!Schema::hasColumn(self::TABLE, 'decided_reason')) {
            Schema::table(self::TABLE, function (Blueprint $t) {
                $t->string('decided_reason', 200)->nullable();
            });
        }
        if (!Schema::hasColumn(self::TABLE, 'scan_result')) {
            Schema::table(self::TABLE, function (Blueprint $t) {
                $t->text('scan_result')->nullable();
            });
        }
    }

    public function down(): void
    {
        foreach (['scan_result', 'decided_reason'] as $column) {
            if (Schema::hasTable(self::TABLE) && Schema::hasColumn(self::TABLE, $column)) {
                Schema::table(self::TABLE, function (Blueprint $t) use ($column) {
                    $t->dropColumn($column);
                });
            }
        }
    }
};
