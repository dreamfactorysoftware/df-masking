<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;

/**
 * Additive: who chose the format of a single column, and when (dm_column.mask_format_by and
 * mask_format_at). For formats chosen before, both are taken from the activity log where it tells.
 *
 * Plain nullable columns, no default and no index; each is looked for on its own, so a run that
 * stopped half way can be repeated.
 */
return new class extends Migration {
    private const TABLE = 'dm_column';

    public function up(): void
    {
        if (!Schema::hasTable(self::TABLE)) {
            return;
        }
        if (!Schema::hasColumn(self::TABLE, 'mask_format_by')) {
            Schema::table(self::TABLE, function (Blueprint $t) {
                $t->string('mask_format_by', 255)->nullable();
            });
        }
        if (!Schema::hasColumn(self::TABLE, 'mask_format_at')) {
            Schema::table(self::TABLE, function (Blueprint $t) {
                $t->timestamp('mask_format_at')->nullable();
            });
        }
        $this->fromActivity();
    }

    public function down(): void
    {
        foreach (['mask_format_at', 'mask_format_by'] as $column) {
            if (Schema::hasTable(self::TABLE) && Schema::hasColumn(self::TABLE, $column)) {
                Schema::table(self::TABLE, function (Blueprint $t) use ($column) {
                    $t->dropColumn($column);
                });
            }
        }
    }

    private function fromActivity(): void
    {
        if (!Schema::hasTable('dm_activity') || !Schema::hasTable('service') || !Schema::hasColumn(self::TABLE, 'mask_format')) {
            return;
        }
        $services = DB::table('service')->pluck('name', 'id')->all();
        $open = [];
        foreach (DB::table(self::TABLE)->whereNotNull('mask_format')->whereNull('mask_format_at')->get(['id', 'service_id', 'table_name', 'column_name', 'mask_format']) as $row) {
            $open[($services[$row->service_id] ?? '') . '.' . $row->table_name . '.' . $row->column_name] = $row;
        }
        if ($open === []) {
            return;
        }
        $log = DB::table('dm_activity')->where('kind', 'decision')->where('meta', 'like', '%"format":%')
            ->select(['id', 'created_at', 'actor', 'target', 'meta'])->lazyByIdDesc(500);
        foreach ($log as $entry) {
            $meta = json_decode((string)$entry->meta, true);
            if (!is_array($meta) || !array_key_exists('format', $meta) || isset($meta['class'])) {
                continue;
            }
            foreach (array_unique([(string)$entry->target, ...(array)($meta['columns'] ?? [])]) as $name) {
                if (isset($open[$name])) {
                    if ($open[$name]->mask_format === $meta['format']) {
                        DB::table(self::TABLE)->where('id', $open[$name]->id)->update(['mask_format_by' => $entry->actor, 'mask_format_at' => $entry->created_at]);
                    }
                    unset($open[$name]);
                }
            }
            if ($open === []) {
                return;
            }
        }
    }
};
