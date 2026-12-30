<?php

use DreamFactory\Core\Masking\Support\PolicyVersion;
use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;

/**
 * Additive: a personal column that is added later is covered for a caller whose other personal columns are all covered
 * (Callers\LaterColumns). `via` says which of the columns of a caller the server covered itself.
 *
 * It is for columns that become known from now on: the setting keeps the last one known today, and nothing changes for
 * that one and those before it.
 */
return new class extends Migration {
    private const SINCE = 'later_columns_since';

    public function up(): void
    {
        if (Schema::hasTable('dm_caller_column') && !Schema::hasColumn('dm_caller_column', 'via')) {
            Schema::table('dm_caller_column', function (Blueprint $t) {
                $t->string('via', 16)->nullable();
            });
        }
        if (Schema::hasTable('dm_setting') && Schema::hasTable('dm_column') && !DB::table('dm_setting')->where('name', self::SINCE)->exists()) {
            DB::table('dm_setting')->insert(['name' => self::SINCE, 'value' => json_encode((int)DB::table('dm_column')->max('id')), 'updated_at' => now()]);
        }
        PolicyVersion::bump();
    }

    /** What was covered stays covered. */
    public function down(): void
    {
        if (Schema::hasTable('dm_setting')) {
            DB::table('dm_setting')->where('name', self::SINCE)->delete();
        }
        if (Schema::hasTable('dm_caller_column') && Schema::hasColumn('dm_caller_column', 'via')) {
            Schema::table('dm_caller_column', function (Blueprint $t) {
                $t->dropColumn('via');
            });
        }
        PolicyVersion::bump();
    }
};
