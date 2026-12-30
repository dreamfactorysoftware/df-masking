<?php

use DreamFactory\Core\Masking\Support\PolicyVersion;
use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;

/**
 * Additive: a caller can get a masked column in a format of its own (`format`), and a column nobody has decided
 * about can be held back for a caller (`gets` = held).
 *
 * Nothing is filled in: nobody sees anything else than before.
 */
return new class extends Migration {
    public function up(): void
    {
        if (Schema::hasTable('dm_caller_column') && !Schema::hasColumn('dm_caller_column', 'format')) {
            Schema::table('dm_caller_column', function (Blueprint $t) {
                $t->string('format', 16)->nullable();
            });
        }
        PolicyVersion::bump();
    }

    /**
     * Version 7.8 does not know these settings and would leave them out, so they have to be ended by somebody first.
     *
     * @throws \RuntimeException while there are any
     */
    public function down(): void
    {
        if (!Schema::hasTable('dm_caller_column') || !Schema::hasColumn('dm_caller_column', 'format')) {
            return;
        }
        $held = DB::table('dm_caller_column')->where('gets', 'held')->count();
        $formats = DB::table('dm_caller_column')->whereNotNull('format')->count();
        if ($held + $formats > 0) {
            throw new \RuntimeException("$held columns are held and $formats have a format of their own for a caller. "
                . 'The version before this one does not know either. End these settings first (PATCH system/data_masking/callers with values null), then roll back.');
        }
        DB::table('dm_caller_column')->where('gets', 'general')->delete(); // says something only beside a held column
        Schema::table('dm_caller_column', function (Blueprint $t) {
            $t->dropColumn('format');
        });
        PolicyVersion::bump();
    }
};
