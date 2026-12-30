<?php

namespace DreamFactory\Core\Masking\Callers;

use DreamFactory\Core\Masking\Baselines\RequestLog;
use DreamFactory\Core\Masking\Support\Time;
use Illuminate\Support\Facades\DB;

/**
 * Whose an entry of the request log is when its number was given again: some databases give the number of a
 * deleted key or person to the next new one. An entry older than the key is of the deleted one.
 */
final class GivenAgain
{
    /** Table => the column of the request log with its numbers. */
    private const COLUMNS = [self::KEYS => 'app_id', self::PEOPLE => 'user_id'];

    public const KEYS = 'app';
    public const PEOPLE = 'user';

    private function __construct()
    {
    }

    /**
     * @param iterable<int|string|null> $ids
     * @return array<int,int> id => when it was made, unix seconds; without those that do not say it
     */
    public static function made(string $table, iterable $ids): array
    {
        $out = [];
        foreach (array_chunk(array_values(array_unique(array_filter(array_map('intval', [...$ids])))), 500) as $chunk) {
            foreach (DB::table($table)->whereIn('id', $chunk)->pluck('created_date', 'id')->all() as $id => $at) {
                if (null !== ($at = Time::ts($at))) {
                    $out[(int)$id] = $at;
                }
            }
        }

        return $out;
    }

    /** From when on the calls with the number of a caller are its own. */
    public static function since(array $caller): int
    {
        [$table, $id] = $caller['app_id'] !== null ? [self::KEYS, (int)$caller['app_id']] : [self::PEOPLE, (int)$caller['user_id']];

        return self::made($table, [$id])[$id] ?? 0;
    }

    /**
     * Runs a grouped query on the request log, and once more with the groups divided when some of its
     * entries are older than the key or person that has their number now.
     *
     * @param \Closure(string,string):list<object> $run gets two SQL expressions to select and group by, as `key_before`
     *        and `person_before` (1: of the one before), and gives rows with app_id, person and first_at as well;
     *        an empty expression stands for nothing to divide
     * @return array{0:list<object>,1:array<string,array<int,int>>} the rows, and when those who have a number of
     *         somebody else were made: table => id => unix seconds
     */
    public static function divided(\Closure $run): array
    {
        $rows = $run('', '');
        $first = [self::KEYS => [], self::PEOPLE => []];
        foreach ($rows as $row) {
            $at = (int)Time::ts($row->first_at);
            foreach ([self::KEYS => $row->app_id, self::PEOPLE => $row->person] as $table => $id) {
                if ($id !== null) {
                    $first[$table][(int)$id] = min($first[$table][(int)$id] ?? $at, $at);
                }
            }
        }
        $again = $before = [];
        foreach ($first as $table => $times) {
            $again[$table] = array_filter(self::made($table, array_keys($times)), static fn (int $made, int $id): bool => $times[$id] < $made, ARRAY_FILTER_USE_BOTH);
            $before[] = self::before($table, $again[$table]);
        }

        return [$before === ['', ''] ? $rows : $run(...$before), $again];
    }

    /** @param array<int,int> $made */
    private static function before(string $table, array $made): string
    {
        $column = self::COLUMNS[$table];
        $of = [];
        foreach ($made as $id => $at) {
            // By number and not by time: every database groups by whole numbers in the same way.
            $own = DB::table(RequestLog::TABLE)->where($column, $id)->where('occurred_at', '>=', Time::fromTs($at))->min('id');
            $of[] = "$column = $id" . ($own === null ? '' : ' AND id < ' . (int)$own);
        }

        return $of === [] ? '' : 'CASE WHEN (' . implode(') OR (', $of) . ') THEN 1 ELSE 0 END';
    }
}
