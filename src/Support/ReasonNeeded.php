<?php

namespace DreamFactory\Core\Masking\Support;

use DreamFactory\Core\Masking\Scanner\ScanVerdict;
use Illuminate\Support\Facades\DB;

/**
 * For which columns "not personal" should come with a reason: those the scan found something in
 * or somebody set a class for, and all columns of a table that holds health data. The decision
 * itself is accepted without one; the interface asks for it, and the Compliance check on decided
 * columns and the evidence report name the decisions that have none.
 */
final class ReasonNeeded
{
    private const HEALTH = 'special_category';

    /** Fields of dm_column that of() reads, beside scan_result. */
    public const FIELDS = ['service_id', 'table_name', 'verdict', 'detected_class'];

    private function __construct()
    {
    }

    /**
     * Tables with a column of health or another special category, as found or as decided.
     *
     * @return array<string,true> keys as key() makes them
     */
    public static function healthTables(): array
    {
        $out = [];
        $rows = DB::table(Tables::COLUMN)
            ->where(static fn ($q) => $q->where('class', self::HEALTH)->orWhere('detected_class', self::HEALTH))
            ->distinct()->get(['service_id', 'table_name']);
        foreach ($rows as $row) {
            $out[self::key($row)] = true;
        }

        return $out;
    }

    /** @param array<string,true> $healthTables */
    public static function of(object $row, array $healthTables): bool
    {
        return $row->verdict !== 'clear'
            || ($row->detected_class ?? null) !== null
            || (ScanVerdict::read($row->{ScanVerdict::COLUMN} ?? null)['verdict'] ?? 'clear') !== 'clear'
            || isset($healthTables[self::key($row)]);
    }

    /** How many columns are marked not personal without the reason they need. */
    public static function missing(): int
    {
        if (!ScanVerdict::stored()) {
            return 0; // reasons cannot be given yet
        }
        $rows = DB::table(Tables::COLUMN . ' as c')
            ->join('service as s', 's.id', '=', 'c.service_id')
            ->where('c.source', 'admin')
            ->where('c.verdict', 'clear')
            ->whereNull('c.' . ScanVerdict::REASON)
            ->get(array_map(static fn (string $f) => 'c.' . $f, [...self::FIELDS, ScanVerdict::COLUMN]));
        $health = $rows->isEmpty() ? [] : self::healthTables();

        return $rows->filter(static fn (object $row) => self::of($row, $health))->count();
    }

    private static function key(object $row): string
    {
        return $row->service_id . '|' . $row->table_name;
    }
}
