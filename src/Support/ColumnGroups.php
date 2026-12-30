<?php

namespace DreamFactory\Core\Masking\Support;

use DreamFactory\Core\Masking\Scanner\ScanVerdict;
use Illuminate\Support\Facades\DB;

/**
 * Where every column stands, for people: each is in one of four groups, on every page and in every count.
 *
 *  - personal: masked, by the scan or by a person;
 *  - decide: a person has to look: the scan is not sure or could not look at the values, something beside the
 *    column says otherwise (Suggestions), or it was marked not personal without a reason while a column of the
 *    same name is personal elsewhere;
 *  - not_personal: a person said so;
 *  - nothing_found: the scan looked at it and recognized nothing, and nobody decided.
 */
final class ColumnGroups
{
    public const PERSONAL = 'personal';
    public const DECIDE = 'decide';
    public const NOT_PERSONAL = 'not_personal';
    public const NOTHING_FOUND = 'nothing_found';
    public const ALL = [self::PERSONAL, self::DECIDE, self::NOT_PERSONAL, self::NOTHING_FOUND];

    /** Why a column that waits is probably personal: the scan says so; else the code of a suggestion. */
    public const BY_SCAN = 'scan';

    /** Nothing says that it is personal: the scan could not look at its values. */
    public const NOT_CHECKED = 'not_checked';

    private function __construct()
    {
    }

    /**
     * @param string|null $unchecked   why the scan could not look at it (ScanVerdict::unchecked())
     * @param list<array> $suggestions Suggestions::of(), or only the first() of them
     */
    public static function of(string $verdict, bool $byPerson, ?string $reason, ?string $unchecked, array $suggestions): string
    {
        if ($verdict !== 'clear') {
            return $verdict === 'masked' ? self::PERSONAL : self::DECIDE;
        }
        if ($byPerson) {
            $elsewhere = (string)$reason === '' && in_array(Suggestions::SAME_NAME, array_column($suggestions, 'code'), true);

            return $elsewhere ? self::DECIDE : self::NOT_PERSONAL;
        }

        return $unchecked !== null || $suggestions !== [] ? self::DECIDE : self::NOTHING_FOUND;
    }

    /**
     * How many columns each group has, by service.
     *
     * @param int[] $serviceIds
     * @return array<int,array{personal:int,decide:int,not_personal:int,nothing_found:int}>
     */
    public static function counts(array $serviceIds): array
    {
        $out = [];
        foreach ($serviceIds as $id) {
            $out[$id] = array_fill_keys(self::ALL, 0);
            foreach (['masked' => self::PERSONAL, 'review' => self::DECIDE] as $verdict => $group) {
                $out[$id][$group] += DB::table(Tables::COLUMN)->where('service_id', $id)->where('verdict', $verdict)->count();
            }
            $suggestions = null;
            $rows = DB::table(Tables::COLUMN)->where('service_id', $id)->where('verdict', 'clear')
                ->select(['id', 'source', 'evidence', ...(ScanVerdict::stored() ? [ScanVerdict::REASON] : [])])->lazyById(1000, 'id');
            foreach ($rows as $row) {
                $suggestions ??= new Suggestions($id);
                $evidence = is_string($row->evidence) ? json_decode($row->evidence, true) : null;
                $byPerson = $row->source === 'admin';
                $first = $suggestions->first((int)$row->id);
                $out[$id][self::of('clear', $byPerson, $row->{ScanVerdict::REASON} ?? null,
                    ScanVerdict::unchecked(is_array($evidence) ? $evidence : []), $first === null ? [] : [$first])]++;
            }
        }

        return $out;
    }

    /**
     * Columns that are probably personal, wait for a decision, and come as they are stored where nobody masks them:
     * the scan is not sure (`why` scan), or something beside the column says so (`why` is the code of the suggestion).
     *
     * @param array<int,string> $services service id => name
     * @return list<array{place:string,service_id:int,service:string,table:string,column:string,class:?string,why:string}>
     */
    public static function waiting(array $services, ?string $table = null): array
    {
        return self::probable(self::toDecide($services, $table));
    }

    /**
     * @param list<array> $columns of toDecide()
     * @return list<array> those of waiting()
     */
    public static function probable(array $columns): array
    {
        return array_values(array_filter($columns, static fn (array $one): bool => $one['why'] !== self::NOT_CHECKED));
    }

    /**
     * Every column of the group `decide`: those of waiting(), and those whose values the scan could not look at (`why`
     * is NOT_CHECKED).
     *
     * @param array<int,string> $services service id => name
     * @return list<array> as waiting()
     */
    public static function toDecide(array $services, ?string $table = null): array
    {
        $out = [];
        foreach ($services as $id => $name) {
            $suggestions = null;
            $rows = DB::table(Tables::COLUMN)->where('service_id', $id)->whereIn('verdict', ['review', 'clear'])
                ->when($table !== null, static fn ($q) => $q->where('table_name', $table))
                ->orderBy('table_name')->orderBy('ordinal')->orderBy('id')
                ->get(['id', 'table_name', 'column_name', 'verdict', 'class', 'source', 'evidence', ...(ScanVerdict::stored() ? [ScanVerdict::REASON] : [])]);
            foreach ($rows as $row) {
                $class = $row->class;
                $why = self::BY_SCAN;
                if ($row->verdict === 'clear') {
                    $suggestions ??= new Suggestions((int)$id);
                    $first = $suggestions->first((int)$row->id);
                    $group = self::of('clear', $row->source === 'admin', $row->{ScanVerdict::REASON} ?? null, ScanVerdict::unchecked($row->evidence), $first === null ? [] : [$first]);
                    if ($group !== self::DECIDE) {
                        continue;
                    }
                    $why = $first['code'] ?? self::NOT_CHECKED;
                    $class = $first === null || $why === Suggestions::WITH_PERSON ? null : $first['class'];
                }
                $out[] = [
                    'place' => CallerColumns::place((int)$id, (string)$row->table_name, (string)$row->column_name),
                    'service_id' => (int)$id, 'service' => (string)$name, 'table' => (string)$row->table_name, 'column' => (string)$row->column_name,
                    'class' => Catalog::has($class) ? (string)$class : null, 'why' => $why,
                ];
            }
        }

        return $out;
    }
}
