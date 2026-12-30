<?php

declare(strict_types=1);

namespace DreamFactory\Core\Masking\Enforcement;

use DreamFactory\Core\Masking\Callers\LaterColumns;
use DreamFactory\Core\Masking\Support\CallerColumns;
use DreamFactory\Core\Masking\Support\Catalog;
use DreamFactory\Core\Masking\Support\ColumnFormats;
use DreamFactory\Core\Masking\Support\EffectiveValues;
use DreamFactory\Core\Masking\Support\Formats;
use DreamFactory\Core\Masking\Support\PolicyVersion;
use DreamFactory\Core\Masking\Support\Subject;
use DreamFactory\Core\Masking\Support\Tables;
use DreamFactory\Core\Masking\Support\Time;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;

/**
 * The masking policy of a table: which columns are masked (verdict masked, or review = masked
 * until an admin decides), with their class, tier and current mask format.
 *
 * Read from dm_column + the current mask formats, cached in the application cache and in a
 * per-process memo, both keyed by PolicyVersion::current() (every decision, rule, format change,
 * scan and inline classification bumps it), so a steady-state request costs no database query.
 *
 * Table names are DreamFactory table names as the scanner stores them (TableSchema::$name:
 * "customers", or "sales.customers" outside the default schema). Lookups are exact first, then
 * case-insensitive, so a URL that differs in case from the stored name still finds its policy.
 */
final class Policy
{
    private const CACHE_TTL = 3600;
    /** For so long other caches may still be from before a column was stored (isFresh()). */
    private const FRESH_SECONDS = 60;
    private const VERDICTS_MASKED = ['masked', 'review'];

    /** Tier order used to pick the strictest entry when one column name means several things. */
    private const TIER_RANK = [Catalog::TIER_RESTRICTED => 0, Catalog::TIER_FREE_TEXT => 1, Catalog::TIER_IDENTITY => 2, Catalog::TIER_QUASI => 3];

    /** @var array<string,mixed> */
    private static array $memo = [];
    private static ?int $memoVersion = null;

    private function __construct()
    {
    }

    /**
     * @return array<string,array{class:?string,tier:string,format:string,verdict:string}>
     *         real column name => entry, for masked and review columns only
     */
    public static function forTable(int $serviceId, string $table): array
    {
        return self::table($serviceId, $table)['masked'];
    }

    /**
     * The full snapshot of a table: masked columns plus every column name dm_column knows
     * (any verdict, exact names), so enforcement can spot columns that were never classified,
     * and the columns an admin decided (their decision is never overridden).
     *
     * `table`: the name dm_column has for it.
     *
     * @return array{masked:array<string,array{class:?string,tier:string,format:string,verdict:string}>,known:array<string,true>,admin:array<string,true>,table:string}
     */
    public static function table(int $serviceId, string $table): array
    {
        $key = 't5:' . $serviceId . ':' . $table; // exact: "Clients" and "clients" may be different tables

        return self::remember($key, function () use ($serviceId, $table): array {
            $rows = self::rows($serviceId, $table);
            if (LaterColumns::concernsAnybody() && self::isFresh($rows)) {
                // What callers get of new columns is stored together with them: not to be read from before that.
                CallerColumns::reload();
            }
            $masked = [];
            $known = [];
            $admin = [];
            $name = $table;
            foreach ($rows as $row) {
                $name = (string)$row->table_name;
                $column = (string)$row->column_name;
                $known[$column] = true; // exact (byte) names: "ÉMAIL" and "émail", "Email" and "email" are different columns
                if ((string)($row->source ?? '') === 'admin') {
                    $admin[strtolower($column)] = true;
                }
                if (in_array((string)$row->verdict, self::VERDICTS_MASKED, true)) {
                    $masked[$column] = self::entry($row->class, $row->tier, (string)$row->verdict, $row);
                }
            }

            return ['masked' => $masked, 'known' => $known, 'admin' => $admin, 'table' => $name];
        });
    }

    /**
     * Every masked column of a service by lower-cased column name (strictest entry when the same
     * name is masked differently in several tables). Used for best-effort stored procedure and
     * function results, whose cells cannot be traced back to a table.
     *
     * @return array<string,array{class:?string,tier:string,format:string,verdict:string}>
     */
    public static function forService(int $serviceId): array
    {
        return self::remember('s3:' . $serviceId, function () use ($serviceId): array {
            $out = [];
            $rows = DB::table(Tables::COLUMN)
                ->where('service_id', $serviceId)
                ->whereIn('verdict', self::VERDICTS_MASKED)
                ->get(['column_name', 'verdict', 'class', 'tier', ...ColumnFormats::columns()]);
            foreach ($rows as $row) {
                $name = strtolower((string)$row->column_name);
                $entry = self::entry($row->class, $row->tier, (string)$row->verdict, $row);
                if (!isset($out[$name]) || self::rank($entry['tier']) < self::rank($out[$name]['tier'])) {
                    $out[$name] = $entry;
                }
            }

            return $out;
        });
    }

    /**
     * The masked columns of a service, each with its table: what forService() is made from, for
     * callers who get single columns otherwise.
     *
     * @return list<array{table:string,column:string,entry:array{class:?string,tier:string,format:string,verdict:string}}>
     */
    public static function placesOf(int $serviceId): array
    {
        return self::remember('p2:' . $serviceId, static function () use ($serviceId): array {
            $out = [];
            $rows = DB::table(Tables::COLUMN)
                ->where('service_id', $serviceId)
                ->whereIn('verdict', self::VERDICTS_MASKED)
                ->get(['table_name', 'column_name', 'verdict', 'class', 'tier', ...ColumnFormats::columns()]);
            foreach ($rows as $row) {
                $out[] = ['table' => (string)$row->table_name, 'column' => (string)$row->column_name, 'entry' => self::entry($row->class, $row->tier, (string)$row->verdict, $row)];
            }

            return $out;
        });
    }

    /**
     * What is hidden from a caller in the result of a routine, by lower-cased column name: a name
     * that is masked for the caller in one table is masked, as strictly as in any of them.
     *
     * @return array<string,array{class:?string,tier:string,format:string,verdict:string}>
     */
    public static function forServiceAndCaller(int $serviceId, Subject $who): array
    {
        $values = EffectiveValues::live();
        $found = [];
        foreach (self::placesOf($serviceId) as $c) {
            $place = CallerColumns::place($serviceId, $c['table'], $c['column']);
            if ($values->hidesColumn($who, $place, $c['entry']['tier'])) {
                $format = $values->formatOf($who, $place, $c['entry']['format'], $c['entry']['tier']);
                $found[] = [$c['column'], ['format' => $format] + $c['entry'], $format !== $c['entry']['format']];
            }
        }
        foreach ($values->addedColumns($who) as $place => $entry) {
            [$service, , $column] = CallerColumns::parts((string)$place);
            if ($service === $serviceId) {
                $found[] = [$column, $entry, false];
            }
        }
        $out = [];
        $chosen = [];
        foreach ($found as [$column, $entry, $own]) {
            $name = strtolower($column);
            $chosen[$name] = $own || ($chosen[$name] ?? false);
            if (!isset($out[$name]) || self::rank($entry['tier']) < self::rank($out[$name]['tier'])) {
                $out[$name] = $entry;
            } elseif ($chosen[$name] && self::rank($entry['tier']) === self::rank($out[$name]['tier'])) {
                // A format of this caller's own in one of the tables: the result does not say which one it is from.
                $out[$name]['format'] = ColumnFormats::lessOf($out[$name]['format'], $entry['format']);
            }
        }

        return $out;
    }

    /**
     * The masked columns enforcement applies to a covered table right now: the stored policy,
     * plus columns dm_column did not know yet, classified inline by name (and stored) first, so
     * nothing is ever served unclassified.
     *
     * @return array<string,array{class:?string,tier:string,format:string,verdict:string}>
     */
    public static function effective(TableTarget $target): array
    {
        $now = self::current($target);

        return self::withDerived($target, $now['masked'], $now['admin']);
    }

    /**
     * The same as one caller gets it, who has columns of its own (EffectiveValues::hasColumns()):
     * the columns hidden from it, and the computed fields made from those.
     *
     * @return array<string,array{class:?string,tier:string,format:string,verdict:string}>
     */
    public static function hiddenFrom(TableTarget $target, Subject $who): array
    {
        $values = EffectiveValues::live();
        $now = self::current($target);
        $place = static fn (string $column): string => CallerColumns::place($target->serviceId, $now['table'], $column);
        $hidden = array_filter(
            $now['masked'],
            static fn (array $entry, int|string $column): bool => $values->hidesColumn($who, $place((string)$column), $entry['tier']),
            ARRAY_FILTER_USE_BOTH
        );
        foreach ($hidden as $column => $entry) {
            $format = $hidden[$column]['format'] = $values->formatOf($who, $place((string)$column), $entry['format'], $entry['tier']);
            if ($format === 'redact' && $entry['format'] !== 'redact') {
                $hidden[$column]['nothing'] = true; // chosen for this caller in place of a form that shows something
            }
        }
        foreach ($values->addedColumns($who) as $at => $entry) {
            [$service, $table, $column] = CallerColumns::parts((string)$at);
            if ($service === $target->serviceId && $table === $now['table'] && (isset($entry['held']) || !isset($now['masked'][$column]))) {
                $hidden[$column] = $entry;
            }
        }
        $decided = $now['admin'];
        foreach ($target->fields as $field) {
            // Real for this caller itself: as an admin's own decision about a computed field.
            if (($field['select_fn'] ?? null) !== null && $values->column($who, $place($field['column']), static fn (): bool => false)) {
                $decided[strtolower($field['column'])] = true;
            }
        }

        return self::withDerived($target, $hidden, $decided);
    }

    /** @return array{masked:array,admin:array<string,true>,table:string} */
    private static function current(TableTarget $target): array
    {
        $snapshot = self::table($target->serviceId, $target->table);
        $new = InlineClassifier::classifyUnknown($target, $snapshot['known'], $snapshot['masked']);
        if ($new === null) {
            return $snapshot;
        }
        $snapshot = self::table($target->serviceId, $target->table);
        $masked = $snapshot['masked'];
        foreach ($new as $column => $verdict) {
            if (!isset($masked[$column]) && in_array($verdict['verdict'], self::VERDICTS_MASKED, true)) {
                $masked[$column] = self::entry($verdict['class'], $verdict['tier'], $verdict['verdict'], (object)[
                    'class' => $verdict['class'],
                    'column_name' => (string)$column,
                    'db_type' => $target->fieldsByColumn()[strtolower((string)$column)]['db_type'] ?? null,
                ]);
            }
        }

        return ['masked' => $masked] + $snapshot;
    }

    /**
     * Computed fields (a SELECT db_function: virtual fields, or a real column with a SELECT
     * override) inherit the masking of the columns their expression reads (DerivedFields), on
     * every request, so a decision on email or ssn reaches a field built from them at once.
     * An admin's own decision on the computed field stands.
     *
     * @param array<string,array{class:?string,tier:string,format:string,verdict:string}> $masked
     * @param array<string,true> $admin lower-cased columns an admin decided
     * @return array<string,array{class:?string,tier:string,format:string,verdict:string}>
     */
    public static function withDerived(TableTarget $target, array $masked, array $admin = []): array
    {
        $real = null;
        $out = $masked;
        foreach ($target->fields as $field) {
            $fn = $field['select_fn'] ?? null;
            if (!is_string($fn) || isset($admin[strtolower($field['column'])])) {
                continue;
            }
            $real ??= $target->realColumns();
            $derived = DerivedFields::derive($fn, $real, $masked);
            if ($derived === null) {
                continue;
            }
            $column = $field['column']; // exact names, like dm_column (Policy::table)
            if (DerivedFields::stricter($derived['entry'], $out[$column] ?? null)) {
                $out[$column] = $derived['entry'];
            }
        }

        return $out;
    }

    /** @return int[] ids of the services Data Masking covers (df-sqldb family). */
    public static function coveredServiceIds(): array
    {
        return ServiceClass::coveredServiceIds();
    }

    /** Drops the per-process memo (tests, long-running processes, after inline writes). */
    public static function forget(): void
    {
        self::$memo = [];
        self::$memoVersion = null;
    }

    /**
     * Policy entry for a stored class/tier. A masked column without a known class fails closed:
     * restricted tier, redact.
     *
     * @param object|null $row the dm_column row, for the format of the column; without it, that of the class
     * @return array{class:?string,tier:string,format:string,verdict:string,no_text?:true} no_text: a number or the like
     */
    public static function entry(mixed $class, mixed $tier, string $verdict, ?object $row = null): array
    {
        $class = is_string($class) && Catalog::has($class) ? $class : null;
        if ($class === null) {
            return ['class' => null, 'tier' => Catalog::TIER_RESTRICTED, 'format' => 'redact', 'verdict' => $verdict];
        }
        $tier = Catalog::tierOf($class) ?? (is_string($tier) && Catalog::isTier($tier) ? $tier : Catalog::TIER_RESTRICTED);
        $format = ($row === null ? Formats::current($class) : ColumnFormats::of($row)) ?? 'redact';
        if ($format === 'token' && $tier === Catalog::TIER_RESTRICTED) {
            $format = 'redact';
        }

        return ['class' => $class, 'tier' => $tier, 'format' => $format, 'verdict' => $verdict]
            + ($row !== null && ColumnFormats::leavesNothing('redact', $row->db_type ?? null) ? ['no_text' => true] : []);
    }

    /**
     * The entry of a column that is held back for a caller: nothing of it comes, and nothing can be compared with it.
     *
     * @param object|null $row the dm_column row, for its type
     * @return array{class:null,tier:string,format:string,verdict:string,held:true}
     */
    public static function held(string $column, ?object $row = null): array
    {
        return [
            'class' => null, 'tier' => Catalog::TIER_RESTRICTED, 'format' => ColumnFormats::held($column, $row->db_type ?? null, $row->{ColumnFormats::KEY_KIND} ?? null),
            'verdict' => 'masked', 'held' => true,
        ];
    }

    /**
     * Whether nothing of a hidden column comes: it is held back or empty, or somebody chose nothing for this caller. A key
     * that comes as another number is covered, held back or not; other numbers have no text to show in their place.
     */
    public static function givesNothing(array $entry): bool
    {
        $format = $entry['format'] ?? null;

        return $format !== ColumnFormats::NUMBER && ($format === 'null' || isset($entry['held']) || isset($entry['nothing']) || (isset($entry['no_text']) && $format !== 'token'));
    }

    private static function rank(string $tier): int
    {
        return self::TIER_RANK[$tier] ?? 0;
    }

    /** Whether a masked column changed just now, so that other caches of this policy version may be older. */
    private static function isFresh(iterable $rows): bool
    {
        foreach ($rows as $row) {
            if (in_array((string)$row->verdict, self::VERDICTS_MASKED, true) && (int)Time::ts($row->updated_at) >= time() - self::FRESH_SECONDS) {
                return true;
            }
        }

        return false;
    }

    /** @return iterable<object> */
    private static function rows(int $serviceId, string $table): iterable
    {
        $columns = ['table_name', 'column_name', 'verdict', 'class', 'tier', 'source', 'updated_at', ...ColumnFormats::columns()];
        $rows = DB::table(Tables::COLUMN)->where('service_id', $serviceId)->where('table_name', $table)->get($columns);
        // Exact (byte) table names first: a case- or accent-insensitive system DB collation also
        // returns the rows of "clients" for "Clients".
        $exact = $rows->filter(static fn ($r) => (string)$r->table_name === $table);
        if ($exact->isNotEmpty()) {
            return $exact->values();
        }
        if ($rows->isEmpty()) {
            $rows = DB::table(Tables::COLUMN)
                ->where('service_id', $serviceId)
                ->whereRaw('LOWER(table_name) = ?', [strtolower($table)])
                ->get($columns);
        }

        return $rows;
    }

    /**
     * Memo + cache under the current policy version. A database failure is NOT cached and is
     * rethrown: enforcement then fails closed rather than serving a table as unmasked.
     */
    private static function remember(string $key, \Closure $load): array
    {
        $version = PolicyVersion::current();
        if (self::$memoVersion !== $version) {
            self::$memo = [];
            self::$memoVersion = $version;
        }
        if (isset(self::$memo[$key])) {
            return self::$memo[$key];
        }
        $cacheKey = 'df-masking:policy:v' . $version . ':' . sha1($key);
        if ($version > 0) {
            try {
                $cached = Cache::get($cacheKey);
                if (is_array($cached)) {
                    return self::$memo[$key] = $cached;
                }
            } catch (\Throwable $e) {
                Log::debug('df-masking: policy cache read failed: ' . $e->getMessage());
            }
        }
        $value = $load();
        if ($version > 0) {
            try {
                Cache::put($cacheKey, $value, self::CACHE_TTL);
            } catch (\Throwable $e) {
                Log::debug('df-masking: policy cache write failed: ' . $e->getMessage());
            }
        }

        return self::$memo[$key] = $value;
    }
}
