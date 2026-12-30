<?php

namespace DreamFactory\Core\Masking\Baselines;

use DreamFactory\Core\Masking\Support\Coverage;
use DreamFactory\Core\Masking\Support\Tables;
use Illuminate\Database\Query\Builder;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Schema;

/**
 * How often sensitive columns were read lately, by DreamFactory's request log (package df-agents).
 *
 * The log notes with each call whether its answer held sensitive fields masked, real, both or
 * none (Enforcement\AnsweredFields). `real` and `masked` count the calls its own filter
 * personal=real and personal=masked lists: of everybody, administrators and tests from the admin
 * interface included. `tests` (null: the log does not tell) says how many of each were such tests. A call that held both is in both. `not_known` counts the reads of records
 * that were answered without such a note, and says why.
 *
 * `counted` and `by_caller` (ReadsByCaller) are the same calls without the admin interface's own: the
 * numbers other pages show as reads. `starts`: when each kind of record begins (RequestLog::starts()).
 */
final class ReadRecord
{
    public const DAYS = 30;

    /** Most tables named in not_known_by. */
    private const MOST = 50;

    /** There is no request log, or nothing writes to it. */
    public const NO_LOG = 'no_log';
    /** Read before the log noted it. */
    public const BEFORE = 'before_recording';
    /** No scan had read the table. */
    public const NOT_SCANNED = 'not_scanned';
    /** Data Masking does not cover the database. */
    public const NOT_COVERED = 'not_covered';
    /** Something else: a routine without column names, a database or a table that is gone. */
    public const OTHER = 'other';
    public const UNREADABLE = 'unreadable';

    /** Values of the ledger column `personal`: bit 1 = masked fields, bit 2 = real ones. */
    private const MASKED = [1, 3];
    private const REAL = [2, 3];

    private function __construct()
    {
    }

    /**
     * Numbers are null when they cannot be known. `since`: from when on the log notes what an
     * answer held; `from`: the start of the days counted; `not_known_reason`: the most frequent
     * of not_known_reasons; `not_known_by`: the same by database and table, the most first;
     * `rows`: the record as a table, each number with how many of it were tests.
     *
     * @param string|null $service only the calls of this database
     * @return array{real:?int,masked:?int,by_admins:?int,not_known:?int,not_known_reason:?string,
     *               tests:?array{real:int,masked:int},not_known_reasons:list<array{reason:string,count:int}>,since:?string,from:string,days:int,
     *               not_known_by:list<array{service:string,table:?string,reason:string,count:int,gone:bool}>,rows:list<array{code:string,count:?int,tests:?int}>}
     */
    public static function capture(int $now, ?string $service = null): array
    {
        $out = [
            'real' => null, 'masked' => null, 'by_admins' => null, 'not_known' => null, 'not_known_reason' => null,
            'not_known_reasons' => [], 'since' => null, 'tests' => null, 'from' => Time::iso($now - self::DAYS * 86400), 'days' => self::DAYS,
            'not_known_by' => [], 'rows' => [],
            'starts' => ['calls' => null, 'refused' => null, 'fields' => null], 'counted' => null, 'by_caller' => null, 'by_caller_more' => 0,
        ];
        try {
            if (!RequestLog::recording() || !Schema::hasTable(RequestLog::TABLE)) {
                return ['not_known_reason' => self::NO_LOG] + $out;
            }

            return self::numbers($now - self::DAYS * 86400, $service)
                + ['starts' => RequestLog::starts()]
                + ReadsByCaller::capture($now - self::DAYS * 86400, $now, $service)
                + $out;
        } catch (\Throwable $e) {
            try {
                Log::warning('df-masking baselines: the request log could not be read: ' . $e->getMessage());
            } catch (\Throwable $ignored) {
            }

            return ['not_known_reason' => self::UNREADABLE] + $out;
        }
    }

    private static function numbers(int $from, ?string $service): array
    {
        $calls = static fn (): Builder => DB::table(RequestLog::TABLE)->where('occurred_at', '>=', Time::carbon($from))
            ->when($service !== null, static fn (Builder $q) => $q->whereIn('service_name', array_values(array_unique([$service, strtolower((string)$service)]))));
        $noted = Schema::hasColumn(RequestLog::TABLE, 'personal');
        $out = [];
        $first = null;
        if ($noted) {
            $admins = DB::table('user')->where('is_sys_admin', true)->pluck('id')->all();
            $out = [
                'real' => $calls()->whereIn('personal', self::REAL)->count(),
                'masked' => $calls()->whereIn('personal', self::MASKED)->count(),
                'by_admins' => $calls()->whereIn('personal', self::REAL)->whereIn('user_id', $admins)->count(),
            ];
            if (Schema::hasColumn(RequestLog::TABLE, 'console')) {
                $out['tests'] = [
                    'real' => $calls()->whereIn('personal', self::REAL)->where('console', true)->count(),
                    'masked' => $calls()->whereIn('personal', self::MASKED)->where('console', true)->count(),
                ];
            }
            $first = self::firstNoted();
        }

        // Reads of records that ended well: what the note is about.
        $open = $calls()->where('status_code', '<', 400)
            ->when($noted, static fn (Builder $q) => $q->whereNull('personal'))
            ->where(static fn (Builder $q) => $q
                ->where(static fn (Builder $t) => $t->where('verb', 'GET')->where('resource', 'like', '_table/%'))
                ->orWhere('resource', 'like', '_proc/%')
                ->orWhere('resource', 'like', '_func/%'));
        $reasons = [];
        $by = [];
        $grouped = static fn (Builder $q) => $q->groupBy('service_name', 'table_name')->get(['service_name', 'table_name', DB::raw('COUNT(*) as n')]);
        $count = static function (object $row, string $reason) use (&$reasons, &$by): void {
            $reasons[$reason] = ($reasons[$reason] ?? 0) + (int)$row->n;
            $by[] = ['service' => (string)$row->service_name, 'table' => $row->table_name === null ? null : (string)$row->table_name, 'reason' => $reason, 'count' => (int)$row->n];
        };
        foreach ($grouped((clone $open)->when($first !== null, static fn (Builder $q) => $q->where('id', '<', $first->id))) as $row) {
            $count($row, self::BEFORE);
        }
        $testsOpen = Schema::hasColumn(RequestLog::TABLE, 'console') ? (clone $open)->where('console', true)->count() : null;
        if ($first !== null) {
            $rows = $grouped($open->where('id', '>', $first->id));
            $why = $rows->isEmpty() ? null : self::explainer();
            foreach ($rows as $row) {
                $count($row, $why((string)$row->service_name, $row->table_name));
            }
        }
        arsort($reasons);
        usort($by, static fn (array $a, array $b): int => [$b['count'], $a['service'], $a['table']] <=> [$a['count'], $b['service'], $b['table']]);

        $by = array_slice($by, 0, self::MOST);
        $services = ReadsByCaller::services();
        foreach ($by as $i => $row) {
            $by[$i]['gone'] = !isset($services[strtolower($row['service'])]);
        }

        return $out + [
            'not_known' => array_sum($reasons),
            'not_known_reason' => array_key_first($reasons),
            'not_known_reasons' => array_map(
                static fn (string $reason, int $count) => ['reason' => $reason, 'count' => $count],
                array_keys($reasons),
                $reasons
            ),
            'since' => $first === null ? null : Time::iso(Time::ts($first->occurred_at)),
            'not_known_by' => $by,
            'rows' => [
                ['code' => 'real', 'count' => $out['real'] ?? null, 'tests' => $out['tests']['real'] ?? null],
                ['code' => 'masked', 'count' => $out['masked'] ?? null, 'tests' => $out['tests']['masked'] ?? null],
                ['code' => 'not_known', 'count' => array_sum($reasons), 'tests' => $testsOpen],
            ],
        ];
    }

    /** The oldest call with a note. One value of the column at a time: each has its place in an index. */
    private static function firstNoted(): ?object
    {
        $first = null;
        foreach ([0, 1, 2, 3] as $value) {
            $row = DB::table(RequestLog::TABLE)->where('personal', $value)->orderBy('id')->first(['id', 'occurred_at']);
            if ($row !== null && ($first === null || $row->id < $first->id)) {
                $first = $row;
            }
        }

        return $first;
    }

    /** @return \Closure(string,?string):string service and table of a call => why its fields were not noted */
    private static function explainer(): \Closure
    {
        $covered = [];
        foreach (Coverage::covered() as $service) {
            $covered[strtolower($service['name'])] = $service['id'];
        }
        $uncovered = array_fill_keys(array_map(static fn (array $s) => strtolower($s['name']), Coverage::uncovered()), true);
        $scanned = [];
        foreach (DB::table(Tables::COLUMN)->whereNotNull('scanned_at')->distinct()->get(['service_id', 'table_name']) as $row) {
            $scanned[$row->service_id . '|' . strtolower((string)$row->table_name)] = true;
        }

        return static function (string $service, ?string $table) use ($covered, $uncovered, $scanned): string {
            $service = strtolower($service);
            if (isset($uncovered[$service])) {
                return self::NOT_COVERED;
            }

            return isset($covered[$service]) && $table !== null && !isset($scanned[$covered[$service] . '|' . strtolower($table)])
                ? self::NOT_SCANNED : self::OTHER;
        };
    }
}
