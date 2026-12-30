<?php

namespace DreamFactory\Core\Masking\Support;

use Illuminate\Support\Facades\Schema;

/**
 * The mask format of a single column. A column has the format of its class (Formats), and by its
 * type a few more to choose from:
 *
 *  - dates, whatever their class: the year, or the year and the month. `year_month` and `year_iso`
 *    come as ISO 8601 ("2024-03", "2024"), which programs can read; `year` keeps the shape of the
 *    date ("2024-••-••");
 *  - whole-number keys: a stand-in number that is the same in every table (Masking\StandInNumber).
 *    It is what a key gets unless its class makes tokens, which can be joined on already, or was
 *    set to null.
 *
 * A key is a column the database declares as one, or whose name says so ("member_id", "memberId").
 * Numbers that name a person outside the database ("national_id", "tax_id") are a key only when the
 * database declares them as one.
 */
final class ColumnFormats
{
    public const COLUMN = 'mask_format';
    public const BY = 'mask_format_by';
    public const AT = 'mask_format_at';
    public const KEY_KIND = 'key_kind';
    public const KEY_REF = 'key_ref';

    public const NUMBER = 'number';
    public const YEAR = 'year';
    public const YEAR_MONTH = 'year_month';
    public const YEAR_ISO = 'year_iso';
    /** Text of a column nobody has decided about, held back for a caller (Masker::HELD). Nobody can choose it. */
    public const HELD = 'held';

    /** How much of a value a format shows, in families that can be compared; the others show nothing. */
    private const SHOWS = [
        'token' => ['stand-in', 1], 'number' => ['stand-in', 1], 'year' => ['date', 1], 'year_iso' => ['date', 1], 'year_month' => ['date', 2],
        'last4' => ['last4', 1], 'initial' => ['initial', 1], 'span' => ['span', 1],
    ];

    /** What an example of a date or a key is made from. */
    private const SAMPLE_DATE = '2024-03-14';
    private const SAMPLE_KEY = 884213;

    /** Names that end like a key and are the number of a person outside the database. */
    private const NOT_KEYS = '/(?:national|citizen|tax|taxpayer|fiscal|vat|passport|licen[cs]e|social[_\s-]?security|ssn|government|gov|voter|identity|personal)[_\s-]?id$/i';

    private static bool $stored = false;
    private static bool $storesWho = false;

    private function __construct()
    {
    }

    /** True when the columns of the migration 2026_12_27_000001 exist. */
    public static function stored(): bool
    {
        // "no" is not remembered: the migration may run any time.
        return self::$stored = self::$stored || Schema::hasColumns(Tables::COLUMN, [self::COLUMN, self::KEY_KIND, self::KEY_REF]);
    }

    /** True when the columns of the migration 2026_12_28_000002 exist. */
    public static function storesWho(): bool
    {
        return self::$storesWho = self::$storesWho || Schema::hasColumns(Tables::COLUMN, [self::BY, self::AT]);
    }

    /** The fields of dm_column that give a column a format of its own, or with null the one of its class. */
    public static function set(?string $format): array
    {
        return [self::COLUMN => $format] + (self::storesWho() ? [
            self::BY => $format === null ? null : mb_substr(Caller::current()->label(), 0, 255),
            self::AT => $format === null ? null : now(),
        ] : []);
    }

    /** Columns of dm_column the format depends on, besides class and column_name. */
    public static function columns(): array
    {
        return self::stored() ? ['db_type', self::COLUMN, self::KEY_KIND] : ['db_type'];
    }

    /** The format a dm_column row is masked with, for its class; null for an unknown class. */
    public static function of(object $row): ?string
    {
        return self::current($row->class, (string)$row->column_name, $row->db_type ?? null, $row->{self::KEY_KIND} ?? null, $row->{self::COLUMN} ?? null);
    }

    public static function current(?string $class, string $column, ?string $type, ?string $keyKind = null, ?string $chosen = null): ?string
    {
        $format = $class === null ? null : Formats::current($class);
        if ($format === null) {
            return null;
        }
        if ($chosen !== null && in_array($chosen, self::allowed($class, $column, $type, $keyKind), true)) {
            return $chosen;
        }

        return in_array($format, ['token', 'null'], true) || !self::isNumericKey($column, $type, $keyKind) ? $format : self::NUMBER;
    }

    /** @return list<string> the formats this column can have */
    public static function allowed(string $class, string $column, ?string $type, ?string $keyKind = null): array
    {
        $formats = Catalog::formatsAllowed($class);
        if (self::isDate($type)) {
            $formats = array_merge([self::YEAR, self::YEAR_MONTH, self::YEAR_ISO], $formats);
        } elseif (self::isNumericKey($column, $type, $keyKind)) {
            $formats = array_merge([self::NUMBER], $formats);
        }

        return array_values(array_unique($formats));
    }

    /** Whether a dm_column row can have a format, with its class. */
    public static function allows(object $row, string $format): bool
    {
        return Catalog::has($row->class ?? null)
            && in_array($format, self::allowed((string)$row->class, (string)$row->column_name, $row->db_type ?? null, $row->{self::KEY_KIND} ?? null), true);
    }

    /**
     * How a column comes that is held back: text as Masker::HELD, whole-number keys as the stand-in every masked key
     * gets, so that records can still be told apart and joined, everything else empty.
     */
    public static function held(string $column, ?string $type, ?string $keyKind = null): string
    {
        return match (true) {
            self::isNumericKey($column, $type, $keyKind) => self::NUMBER,
            JsonType::of($type) !== JsonType::TEXT, preg_match('/^(?:time|interval|year)\b/i', trim((string)$type)) === 1 => 'null',
            default => self::HELD,
        };
    }

    /** The one of two formats that shows less of a value; where that cannot be said, one that shows nothing. */
    public static function lessOf(string $a, string $b): string
    {
        [$x, $y] = [self::SHOWS[$a] ?? null, self::SHOWS[$b] ?? null];

        return match (true) {
            $a === $b, $x === null => $a,
            $y === null => $b,
            $x[0] !== $y[0] => 'redact',
            default => $x[1] <= $y[1] ? $a : $b,
        };
    }

    /** Whether nothing is left of a column of this type: numbers and the like have no text to show in their place. */
    public static function leavesNothing(?string $format, ?string $type): bool
    {
        return JsonType::masked(JsonType::of($type), $format) === JsonType::NULL;
    }

    public static function isDate(?string $type): bool
    {
        return preg_match('/^(?:date|datetime2?|smalldatetime|datetimeoffset|timestamp|timestamptz)\b/i', trim((string)$type)) === 1;
    }

    public static function isNumericKey(string $column, ?string $type, ?string $keyKind = null): bool
    {
        return ($keyKind !== null || (self::isKeyName($column) && preg_match(self::NOT_KEYS, $column) !== 1)) && self::isWholeNumber($type);
    }

    /** "id", "member_id", "memberId"; not "paid" or "VALID". */
    public static function isKeyName(string $column): bool
    {
        return preg_match('/(?:^|[_\s-])id$/i', $column) === 1 || preg_match('/[a-z0-9]I[dD]$/', $column) === 1;
    }

    /** Types that hold every number of the size their values have. */
    private static function isWholeNumber(?string $type): bool
    {
        $type = trim((string)$type);
        if (preg_match('/^(?:(?:small|big)?int|integer|int[248]|(?:small|big)?serial|serial[248])\b/i', $type) === 1) {
            return true;
        }
        if (preg_match('/^(?:number|numeric|decimal)\b\s*(?:\(\s*(\d+)\s*(?:,\s*(\d+)\s*)?\))?/i', $type, $m) !== 1) {
            return false;
        }

        return ($m[1] ?? '') === '' || ((int)$m[1] >= 19 && (int)($m[2] ?? 0) === 0);
    }

    /** A made-up value to show what a date or key format does; null for the formats of classes. */
    public static function sample(string $format, ?string $type): string|int|null
    {
        return match (true) {
            $format === self::NUMBER => self::SAMPLE_KEY,
            self::isDate($type) => self::SAMPLE_DATE,
            default => null,
        };
    }

    /** Drops the memo (tests). */
    public static function forget(): void
    {
        self::$stored = self::$storesWho = false;
    }
}
