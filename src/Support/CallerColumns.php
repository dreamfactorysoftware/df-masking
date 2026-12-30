<?php

namespace DreamFactory\Core\Masking\Support;

use DreamFactory\Core\Masking\Enforcement\Policy;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;

/**
 * Single columns a caller gets otherwise than in general ("masked, but service_date real"), as
 * stored in dm_caller_column. What they mean together with everything else is decided in
 * EffectiveValues.
 *
 * `gets` of a row:
 *  - masked: as the kind of the column says, or in a `format` of this caller's own;
 *  - real;
 *  - held: nobody has decided about the column yet, and until then nothing of it comes. Once it has a kind that is
 *    settled, it is masked; once a person says that it is not personal, the hold is over (withoutNeed()). With the
 *    format `nothing` somebody chose that for this caller: then it waits for nobody, and no decision about the column
 *    ends it;
 *  - general: as if nothing were set, for a caller that would else get what new keys get.
 *
 * Who has any is part of the settings snapshot (Settings::callersWithColumns()): a request of
 * anybody else reads nothing here. The columns of one caller are cached under the policy version.
 */
final class CallerColumns
{
    public const MASKED = 'masked';
    public const REAL = 'real';
    public const HELD = 'held';
    public const GENERAL = 'general';
    /** `format` of a held row that somebody chose: nothing of the column, whatever is decided about it. */
    public const NOTHING = 'nothing';

    /** `via` of a row the server stored itself, as all other personal columns are covered (Callers\LaterColumns). */
    public const BY_SERVER = 'others_covered';

    private const CACHE_TTL = 3600;

    private static bool $stored = false;
    private static bool $storesFormat = false;
    private static bool $storesVia = false;
    /** @var array<string,array<string,array>> */
    private static array $memo = [];
    private static ?int $memoVersion = null;

    private function __construct()
    {
    }

    /** True when the table of the migration 2026_12_28_000001 exists. */
    public static function stored(): bool
    {
        // "no" is not remembered: the migration may run any time.
        return self::$stored = self::$stored || Schema::hasTable(Tables::CALLER_COLUMN);
    }

    /** True when the column of the migration 2026_12_29_000001 exists: a format for one caller, and columns held back. */
    public static function storesFormat(): bool
    {
        return self::$storesFormat = self::$storesFormat || (self::stored() && Schema::hasColumn(Tables::CALLER_COLUMN, 'format'));
    }

    /** The same migration keeps an older version from showing what is held. */
    public static function storesHeld(): bool
    {
        return self::storesFormat();
    }

    /** True when the column of the migration 2026_12_29_000003 exists: which rows the server stored itself. */
    public static function storesVia(): bool
    {
        return self::$storesVia = self::$storesVia || (self::stored() && Schema::hasColumn(Tables::CALLER_COLUMN, 'via'));
    }

    /**
     * The columns the server covered itself. Not a part of the settings: they work like any other.
     *
     * @return array<string,array<string,true>> caller => place => true
     */
    public static function byServer(): array
    {
        $out = [];
        if (self::storesVia()) {
            foreach (DB::table(Tables::CALLER_COLUMN)->where('via', self::BY_SERVER)->get(['who', 'service_id', 'table_name', 'column_name']) as $row) {
                $out[(string)$row->who][self::place((int)$row->service_id, (string)$row->table_name, (string)$row->column_name)] = true;
            }
        }

        return $out;
    }

    /** Whether a value of `gets` keeps the stored value from the caller; one nobody knows does. */
    public static function covers(?string $gets): bool
    {
        return $gets !== null && $gets !== self::REAL && $gets !== self::GENERAL;
    }

    /** @param array{gets:string,format?:?string}|null $row whether the caller gets nothing of the column because somebody chose so */
    public static function isNothing(?array $row): bool
    {
        return $row !== null && $row['gets'] === self::HELD && ($row['format'] ?? null) === self::NOTHING;
    }

    /** @param array<string,array{gets:string}> $rows */
    public static function anyCovers(array $rows): bool
    {
        foreach ($rows as $row) {
            if (self::covers($row['gets'])) {
                return true;
            }
        }

        return false;
    }

    /**
     * What is stored of a column. `format` is there only where the caller has one of its own.
     *
     * @return array{gets:string,class:?string,format?:string}
     */
    public static function row(string $gets, ?string $class = null, ?string $format = null): array
    {
        return ['gets' => $gets, 'class' => $class] + ($format === null ? [] : ['format' => $format]);
    }

    /** `gets` as it is stored; anything unknown is masked. */
    private static function known(mixed $gets): string
    {
        return in_array($gets, [self::REAL, self::HELD, self::GENERAL], true) ? $gets : self::MASKED;
    }

    /** @return list<string> */
    private static function fields(): array
    {
        return ['service_id', 'table_name', 'column_name', 'gets', 'class', ...(self::storesFormat() ? ['format'] : [])];
    }

    /** What stands for a column wherever callers and columns are looked up together. */
    public static function place(int $serviceId, string $table, string $column): string
    {
        return $serviceId . "\0" . $table . "\0" . $column;
    }

    /** @return array{0:int,1:string,2:string} service id, table, column */
    public static function parts(string $place): array
    {
        [$service, $table, $column] = explode("\0", $place, 3) + ['0', '', ''];

        return [(int)$service, $table, $column];
    }

    /**
     * Everything stored.
     *
     * @return array<string,array<string,array{gets:string,class:?string,format?:string}>> caller (Subject::key()) => place => row
     */
    public static function all(): array
    {
        $out = [];
        if (self::stored()) {
            foreach (DB::table(Tables::CALLER_COLUMN)->orderBy('id')->get(['who', ...self::fields()]) as $row) {
                $out[(string)$row->who][self::place((int)$row->service_id, (string)$row->table_name, (string)$row->column_name)]
                    = self::row(self::known($row->gets), Catalog::has($row->class) ? (string)$row->class : null, $row->format ?? null);
            }
        }

        return $out;
    }

    /**
     * Who has columns of its own, for the settings snapshot.
     *
     * @return array<string,bool> caller => whether some of them are masked
     */
    public static function callers(): array
    {
        $out = [];
        if (self::stored()) {
            foreach (DB::table(Tables::CALLER_COLUMN)->distinct()->get(['who', 'gets']) as $row) {
                $out[(string)$row->who] = ($out[(string)$row->who] ?? false) || self::covers((string)$row->gets);
            }
        }

        return $out;
    }

    /**
     * The columns of one caller for enforcement. `entry`: how a column is masked that is not
     * sensitive for others (Policy::entry), or that is held; null for all others, their entry is that of the policy,
     * with `format` in place of its own where there is one.
     *
     * @return array<string,array{gets:string,class:?string,entry:?array,format?:?string}> place => row
     */
    public static function of(string $who): array
    {
        if (!array_key_exists($who, Settings::callersWithColumns())) {
            return [];
        }
        $version = PolicyVersion::current();
        if (self::$memoVersion !== $version) {
            self::$memo = [];
            self::$memoVersion = $version;
        }
        if (isset(self::$memo[$who])) {
            return self::$memo[$who];
        }
        $key = self::cacheKey($version, $who);
        try {
            $cached = $version > 0 ? Cache::get($key) : null;
        } catch (\Throwable $e) {
            $cached = null;
        }
        if (!is_array($cached)) {
            $cached = self::load($who); // a failure is not kept: enforcement then answers with an error
            try {
                if ($version > 0) {
                    Cache::put($key, $cached, self::CACHE_TTL);
                }
            } catch (\Throwable $e) {
                // uncached is fine
            }
        }

        return self::$memo[$who] = $cached;
    }

    private static function cacheKey(int $version, string $who): string
    {
        return 'df-masking:caller-columns:v' . $version . ':' . $who;
    }

    /** Has the columns of every caller read again, under the same policy version. */
    public static function reload(): void
    {
        self::$memo = [];
        $version = PolicyVersion::current();
        try {
            foreach ($version > 0 ? array_keys(Settings::callersWithColumns()) : [] as $who) {
                Cache::forget(self::cacheKey($version, (string)$who));
            }
        } catch (\Throwable $e) {
            // no cache store: nothing cached
        }
    }

    private static function load(string $who): array
    {
        $out = [];
        $keys = [];
        foreach (DB::table(Tables::CALLER_COLUMN)->where('who', $who)->orderBy('id')->get(self::fields()) as $row) {
            $place = self::place((int)$row->service_id, (string)$row->table_name, (string)$row->column_name);
            $gets = self::known($row->gets);
            $class = self::covers($gets) && Catalog::has($row->class) ? (string)$row->class : null;
            // Held, and no scan lists it now: still held.
            $out[$place] = ['gets' => $gets, 'class' => $class, 'entry' => $gets === self::HELD ? Policy::held((string)$row->column_name) : null];
            if (($row->format ?? null) !== null) {
                $out[$place]['format'] = (string)$row->format;
            }
            if ($class !== null || $gets === self::HELD || isset($out[$place]['format'])) {
                $keys[(int)$row->service_id][(string)$row->table_name] = true;
            }
        }
        foreach ($keys as $service => $tables) {
            foreach (array_chunk(array_map('strval', array_keys($tables)), 200) as $chunk) {
                $rows = DB::table(Tables::COLUMN)->where('service_id', $service)->whereIn('table_name', $chunk)
                    ->get(['table_name', 'column_name', 'verdict', 'class', ...ColumnFormats::columns()]);
                foreach ($rows as $row) {
                    $place = self::place($service, (string)$row->table_name, (string)$row->column_name);
                    if (!isset($out[$place])) {
                        continue;
                    }
                    $sensitive = in_array($row->verdict, ['masked', 'review'], true);
                    if (self::isNothing($out[$place])) {
                        $out[$place]['entry'] = Policy::held((string)$row->column_name, $row);
                        continue;
                    }
                    if (isset($out[$place]['format']) && (!$sensitive || !ColumnFormats::allows($row, $out[$place]['format']))) {
                        $out[$place]['format'] = null; // its kind changed: as for everybody
                    }
                    if ($out[$place]['gets'] === self::HELD && $row->verdict !== 'clear') {
                        $out[$place]['entry'] = $row->verdict === 'masked' ? null : Policy::held((string)$row->column_name, $row);
                    } elseif ($out[$place]['class'] !== null && !$sensitive) {
                        $row->class = $out[$place]['class'];
                        $out[$place]['entry'] = Policy::entry($row->class, null, 'masked', $row);
                    } elseif ($out[$place]['gets'] === self::HELD) {
                        $out[$place]['entry'] = Policy::held((string)$row->column_name, $row);
                    }
                }
            }
        }

        return $out;
    }

    /**
     * Stores what differs from $before; inside the transaction of the caller.
     *
     * @param array<string,array<string,array{gets:string,class:?string,format?:string}>> $before
     * @param array<string,array<string,array{gets:string,class:?string,format?:string}>> $after
     */
    public static function store(array $before, array $after, string $label): void
    {
        foreach (array_keys($before + $after) as $who) {
            $who = (string)$who;
            foreach (array_diff_key($before[$who] ?? [], $after[$who] ?? []) as $place => $row) {
                self::storedRow($who, (string)$place)->delete();
            }
            foreach ($after[$who] ?? [] as $place => $row) {
                if (($before[$who][$place] ?? null) == $row) {
                    continue;
                }
                $values = ['gets' => $row['gets'], 'class' => $row['class'], 'updated_by' => $label, 'updated_at' => now()]
                    + (self::storesFormat() ? ['format' => $row['format'] ?? null] : []) + (self::storesVia() ? ['via' => null] : []);
                if (isset($before[$who][$place])) {
                    self::storedRow($who, (string)$place)->update($values);
                    continue;
                }
                [$service, $table, $column] = self::parts((string)$place);
                DB::table(Tables::CALLER_COLUMN)->insert($values + [
                    'who' => $who, 'service_id' => $service, 'table_name' => $table, 'column_name' => $column, 'place' => hash('sha256', (string)$place),
                ]);
            }
        }
    }

    private static function storedRow(string $who, string $place): \Illuminate\Database\Query\Builder
    {
        return DB::table(Tables::CALLER_COLUMN)->where('who', $who)->where('place', hash('sha256', $place));
    }

    public static function forgetService(int $serviceId): void
    {
        if (self::stored()) {
            DB::table(Tables::CALLER_COLUMN)->where('service_id', $serviceId)->delete();
        }
    }

    public static function forgetRole(int $roleId): void
    {
        if (self::stored()) {
            DB::table(Tables::CALLER_COLUMN)->whereIn('who', ["role:$roleId", "role:$roleId:ai"])->delete();
        }
    }

    /**
     * Ends what a decision about a column has made needless, for everybody: the masking of keys that were masked only
     * for the sake of a linked key, once no key linked to them is sensitive any more, and holds on columns a person said
     * are not personal.
     *
     * @return list<array{who:string,place:string}> the holds that ended
     */
    public static function withoutNeed(int $serviceId): array
    {
        if (!self::stored()) {
            return [];
        }
        $ended = self::storesHeld() ? self::endHolds($serviceId) : [];
        self::withoutLinksToNothing($serviceId);

        return $ended;
    }

    /** @return list<array{who:string,place:string}> for whom a column is held */
    public static function holdsOn(int $serviceId, string $table, string $column): array
    {
        $place = self::place($serviceId, $table, $column);

        return !self::storesHeld() ? [] : DB::table(Tables::CALLER_COLUMN)->where('service_id', $serviceId)->where('place', hash('sha256', $place))
            ->where('gets', self::HELD)->where(self::undecided(...))->orderBy('id')->pluck('who')->map(static fn ($who): array => ['who' => (string)$who, 'place' => $place])->all();
    }

    /** Without the rows somebody chose nothing for. */
    private static function undecided(\Illuminate\Database\Query\Builder $q): void
    {
        $q->whereNull('format')->orWhere('format', '<>', self::NOTHING);
    }

    /** @return list<array{who:string,place:string}> */
    private static function endHolds(int $serviceId): array
    {
        $held = DB::table(Tables::CALLER_COLUMN)->where('service_id', $serviceId)->whereIn('gets', [self::HELD, self::GENERAL])
            ->where(self::undecided(...))->orderBy('id')
            ->get(['id', 'who', 'table_name', 'column_name', 'gets']);
        if ($held->isEmpty()) {
            return [];
        }
        $decided = [];
        foreach (DB::table(Tables::COLUMN)->where('service_id', $serviceId)->where('verdict', 'clear')->where('source', 'admin')->get(['table_name', 'column_name']) as $row) {
            $decided[self::place($serviceId, (string)$row->table_name, (string)$row->column_name)] = true;
        }
        $gone = $ended = [];
        foreach ($held as $row) {
            $place = self::place($serviceId, (string)$row->table_name, (string)$row->column_name);
            if (isset($decided[$place])) {
                $gone[] = $row->id;
                if ($row->gets === self::HELD) {
                    $ended[] = ['who' => (string)$row->who, 'place' => $place];
                }
            }
        }
        foreach (array_chunk($gone, 500) as $chunk) {
            DB::table(Tables::CALLER_COLUMN)->whereIn('id', $chunk)->delete();
        }

        return $ended;
    }

    private static function withoutLinksToNothing(int $serviceId): void
    {
        $rows = DB::table(Tables::CALLER_COLUMN)->where('service_id', $serviceId)->whereNotNull('class')->get(['id', 'table_name', 'column_name', 'gets']);
        if ($rows->isEmpty()) {
            return;
        }
        $linked = new LinkedColumns([$serviceId]);
        $gone = [];
        foreach ($rows as $row) {
            $id = $linked->idOf($serviceId, (string)$row->table_name, (string)$row->column_name);
            $sensitive = $id === null ? [] : array_filter($linked->keysWith($id), static fn (object $o): bool => in_array($o->verdict, ['masked', 'review'], true));
            if ($sensitive === []) {
                $gone[$row->gets === self::HELD ? 'held' : 'masked'][] = $row->id;
            }
        }
        if (isset($gone['masked'])) {
            DB::table(Tables::CALLER_COLUMN)->whereIn('id', $gone['masked'])->delete();
        }
        if (isset($gone['held'])) { // held for its own sake as well
            DB::table(Tables::CALLER_COLUMN)->whereIn('id', $gone['held'])->update(['class' => null]);
        }
    }

    /** Drops the memo (tests, after writes). */
    public static function forget(): void
    {
        self::$memo = [];
        self::$memoVersion = null;
        self::$stored = self::$storesFormat = self::$storesVia = false;
    }
}
