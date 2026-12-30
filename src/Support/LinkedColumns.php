<?php

namespace DreamFactory\Core\Masking\Support;

use Illuminate\Support\Facades\DB;

/**
 * Columns to decide about together.
 *
 *  - Keys of one database that name the same record: linked by a foreign key, or with the same key
 *    name ("member_id" and "memberId"; a plain "id" says nothing). When one of them is masked and
 *    another is not, their values no longer match.
 *  - The dates of one table: they tell about the same record.
 *
 * Reads names and verdicts from dm_column, never a value.
 */
final class LinkedColumns
{
    /** @var array<int,list<int>> dm_column id => ids of its group, itself included */
    private array $keys = [];
    /** @var array<int,list<int>> first id of a group => those of its keys that are masked or to review */
    private array $sensitive = [];
    /** @var array<int,list<int>> */
    private array $dates = [];
    /** @var array<int,object> */
    private array $rows = [];

    /** @var array<string,int> CallerColumns::place() => dm_column id */
    private array $places = [];

    /** @param int[] $serviceIds */
    public function __construct(array $serviceIds)
    {
        foreach (array_unique($serviceIds) as $serviceId) {
            $rows = DB::table(Tables::COLUMN)->where('service_id', $serviceId)->orderBy('table_name')->orderBy('ordinal')->orderBy('id')
                ->get(array_unique(['id', 'service_id', 'table_name', 'column_name', 'verdict', 'class', ...ColumnFormats::columns(), ...(ColumnFormats::stored() ? [ColumnFormats::KEY_REF] : [])]));
            $this->group($rows->all());
        }
        foreach ($this->rows as $id => $row) {
            $this->places[CallerColumns::place((int)$row->service_id, (string)$row->table_name, (string)$row->column_name)] = $id;
        }
    }

    /** The dm_column id of a column that is a key or a date; null for any other. */
    public function idOf(int $serviceId, string $table, string $column): ?int
    {
        return $this->places[CallerColumns::place($serviceId, $table, $column)] ?? null;
    }

    /** @return list<list<object>> the keys that name the same record, for every group of at least two */
    public function keyGroups(): array
    {
        $groups = [];
        foreach ($this->keys as $ids) {
            if (count($ids) > 1) {
                $groups[$ids[0]] ??= array_map(fn (int $id) => $this->rows[$id], $ids);
            }
        }

        return array_values($groups);
    }

    /** @return list<object> the other columns of the key's group; [] when it stands alone or is no key */
    public function keysWith(int $id): array
    {
        return $this->others($this->keys, $id);
    }

    /** @return list<object> those of keysWith() that are masked or to review */
    public function sensitiveWith(int $id): array
    {
        $ids = $this->keys[$id] ?? [];
        if ($ids === []) {
            return [];
        }
        // Asked for every key of a database: a group is looked through once.
        $this->sensitive[$ids[0]] ??= array_values(array_filter($ids, fn (int $one): bool => $this->rows[$one]->verdict !== 'clear'));

        return array_map(fn (int $one): object => $this->rows[$one], array_values(array_diff($this->sensitive[$ids[0]], [$id])));
    }

    /** @return list<object> the other dates of the table; [] when the column is no date */
    public function datesWith(int $id): array
    {
        return $this->others($this->dates, $id);
    }

    private function others(array $groups, int $id): array
    {
        return array_values(array_map(fn (int $other) => $this->rows[$other], array_diff($groups[$id] ?? [], [$id])));
    }

    /** @param list<object> $rows of one service */
    private function group(array $rows): void
    {
        $byName = [];
        $byPlace = [];
        $parent = [];
        $dates = [];
        foreach ($rows as $row) {
            $id = (int)$row->id;
            $name = (string)$row->column_name;
            if (ColumnFormats::isDate($row->db_type)) {
                $this->rows[$id] = $row;
                $dates[(string)$row->table_name][] = $id;
                continue;
            }
            $byPlace[strtolower($row->table_name . '.' . $name)] = $id;
            if (($row->{ColumnFormats::KEY_KIND} ?? null) !== null || ColumnFormats::isKeyName($name)) {
                $this->rows[$id] = $row;
                $parent[$id] = $id;
            }
        }
        foreach ($dates as $ids) {
            foreach ($ids as $id) {
                $this->dates[$id] = $ids;
            }
        }
        $find = static function (int $id) use (&$parent): int {
            while ($parent[$id] !== $id) {
                $id = $parent[$id] = $parent[$parent[$id]];
            }

            return $id;
        };
        foreach ($rows as $row) {
            $id = (int)$row->id;
            if (!isset($parent[$id])) {
                continue;
            }
            $ref = $row->{ColumnFormats::KEY_REF} ?? null;
            $target = $ref === null ? null : ($byPlace[strtolower($ref)] ?? null);
            if ($target !== null && isset($parent[$target])) {
                $parent[$find($id)] = $find($target);
            }
            $name = strtolower((string)preg_replace('/[^\p{L}\p{N}]+/u', '', (string)$row->column_name));
            if ($name !== 'id' && ColumnFormats::isKeyName((string)$row->column_name)) {
                $byName[$name] ??= $id;
                $parent[$find($id)] = $find($byName[$name]);
            }
        }
        $groups = [];
        foreach (array_keys($parent) as $id) {
            $groups[$find($id)][] = $id;
        }
        foreach ($groups as $ids) {
            foreach ($ids as $id) {
                $this->keys[$id] = $ids;
            }
        }
    }
}
