<?php

namespace DreamFactory\Core\Masking\Support;

use Illuminate\Support\Facades\DB;

/**
 * Databases with made-up records, which the admin interface makes for people without one at hand. What comes with
 * them says nothing about the instance: scanning one is not the first scan that decides what new keys get, and the
 * decisions about its columns are recorded as made by the sample data.
 */
final class MadeUpData
{
    /** Who decided, in the activity log and beside the column. */
    public const BY = 'Sample data';
    /** Their names begin so. */
    public const NAME = 'sample_claims';

    private function __construct()
    {
    }

    /** Notes that this database is one of them; false for any other. */
    public static function mark(int $service, string $name, string $type): bool
    {
        if ($type !== 'sqlite' || preg_match('/^' . self::NAME . '(_\\d+)?$/D', $name) !== 1) {
            return false;
        }
        $ids = self::ids();
        if (!in_array($service, $ids, true)) {
            Settings::set(Settings::MADE_UP, [...$ids, $service]);
        }

        return true;
    }

    /** It was deleted: an id can be given out again. */
    public static function forget(int $service): void
    {
        $ids = self::ids();
        if (in_array($service, $ids, true)) {
            Settings::set(Settings::MADE_UP, array_values(array_diff($ids, [$service])));
        }
    }

    /** @return list<int> */
    public static function ids(): array
    {
        $ids = Settings::get(Settings::MADE_UP);

        return is_array($ids) ? array_values(array_map('intval', $ids)) : [];
    }

    /** Whether the columns known so far are all in such databases. */
    public static function isAll(): bool
    {
        $ids = self::ids();

        return $ids !== [] && DB::table(Tables::COLUMN)->whereIn('service_id', $ids)->exists()
            && !DB::table(Tables::COLUMN)->whereNotIn('service_id', $ids)->exists();
    }

    /** Whether the decision about this column came with the made-up records; what a person decides there later is theirs. */
    public static function decided(object $row): bool
    {
        return $row->source === 'admin' && ($row->decided_by ?? null) === self::BY && ($row->decided_by_id ?? null) === null
            && in_array((int)$row->service_id, self::ids(), true);
    }

    /** @param list<string> $columns ids (service.table.column) */
    public static function areIn(array $columns): bool
    {
        $names = DB::table('service')->whereIn('id', self::ids())->pluck('name')->all();
        foreach ($columns as $column) {
            if (array_filter($names, static fn ($name): bool => str_starts_with($column, $name . '.')) === []) {
                return false;
            }
        }

        return $columns !== [];
    }
}
