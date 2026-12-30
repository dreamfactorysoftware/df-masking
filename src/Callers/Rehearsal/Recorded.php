<?php

namespace DreamFactory\Core\Masking\Callers\Rehearsal;

use DreamFactory\Core\Masking\Baselines\RequestLog;
use DreamFactory\Core\Masking\Callers\GivenAgain;
use DreamFactory\Core\Masking\Callers\RecentCalls;
use DreamFactory\Core\Masking\Support\Time;
use Illuminate\Database\Query\Builder;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;

/**
 * The kinds of calls a caller made lately and got answered, by the request log, without those of the
 * admin interface. At most the newest ones of each caller are looked at, so that a busy key takes no
 * longer than a quiet one; `from` says how far back that is.
 */
final class Recorded
{
    /** Newest calls looked at, for one caller and for all of them together. */
    private const NEWEST = 3000;
    private const TOGETHER = 10000;
    private const LEAST = 200;

    /** Most different ends of calls of one caller. */
    private const MOST = 1000;

    private readonly bool $on;
    private readonly bool $hasShape;
    private readonly bool $hasOutcome;
    private readonly bool $hasConsole;
    private int $newest = self::NEWEST;

    /** @var array<string,int> from when on calls are of a caller, by its number */
    private array $made = [];

    /** @var list<int> */
    private array $admins = [];

    /** @var array<string,true>|null services that run a script, lower case */
    private ?array $scripts = null;

    public function __construct(private readonly int $from, private readonly int $until)
    {
        $this->on = RequestLog::recording() && Schema::hasTable(RequestLog::TABLE);
        $columns = $this->on ? Schema::getColumnListing(RequestLog::TABLE) : [];
        $this->hasShape = in_array('query_shape', $columns, true);
        $this->hasOutcome = in_array('outcome', $columns, true);
        $this->hasConsole = in_array('console', $columns, true);
        if ($this->on) {
            $this->admins = array_map('intval', DB::table('user')->where('is_sys_admin', true)->pluck('id')->all());
        }
    }

    /** So many callers will be asked about. */
    public function share(int $callers): void
    {
        $this->newest = max(self::LEAST, min(self::NEWEST, intdiv(self::TOGETHER, max(1, $callers))));
    }

    public function on(): bool
    {
        return $this->on;
    }

    /** @return list<int> */
    public function admins(): array
    {
        return $this->admins;
    }

    /**
     * Null when the log does not tell this caller apart, or there is none.
     *
     * @return array{kinds:list<Kind>,from:int,calls:int}|null
     */
    public function of(array $caller): ?array
    {
        $who = RecentCalls::who($caller);
        if (!$this->on || $who === []) {
            return null;
        }
        $from = max($this->from, $this->made($caller));
        $query = RecentCalls::only($this->calls($from), $who, $this->admins);
        $reads = RequestLog::reads();
        $reads === null ? $query->where('status_code', '<', 400) : $reads::counted($query);
        // The newest ones as they are, put together here: databases group by long texts slowly.
        $rows = $query->orderByDesc('id')->limit($this->newest + 1)
            ->get(['service_name', 'table_name', 'verb', 'resource', 'occurred_at', ...($this->hasShape ? ['query_shape'] : []), ...($this->hasOutcome ? ['outcome'] : [])]);
        if ($rows->count() > $this->newest) {
            $from = max($from, (int)Time::ts($rows->pop()->occurred_at));
        }
        $kinds = $known = [];
        foreach ($rows as $row) {
            $part = preg_match('/^(_table|_schema|_proc|_func|_spec)(.*)$/s', (string)$row->resource, $m) === 1 ? $m[1] : '';
            $byId = $part === '_table' && substr_count($m[2], '/') > 1;
            $as = [$row->service_name, $part, $row->table_name, $row->verb, $byId, $row->query_shape ?? null, !$this->hasOutcome || $row->outcome !== null];
            $kind = $known[serialize($as)] ??= $this->kind($kinds, ...$as);
            $kind->calls++;
            $kind->last ??= (int)Time::ts($row->occurred_at);
        }
        $calls = $rows->count();

        return ['kinds' => array_values($kinds), 'from' => $from, 'calls' => $calls];
    }

    /** @param array<string,Kind> $kinds those found before, by what makes them one kind */
    private function kind(array &$kinds, ?string $service, string $part, ?string $table, ?string $verb, bool $byId, ?string $query, bool $outcome): Kind
    {
        $shape = Kind::shape($query);
        // Entries from before an outcome was kept have no shape either.
        $recorded = $part !== '_table' || ($this->hasShape && ($outcome || $query !== null));

        return $kinds[serialize([$service, $part, $table, $verb, $byId, $recorded, $shape])]
            ??= new Kind((string)$service, $part, $table, strtoupper((string)$verb), $byId, $recorded, $shape);
    }

    /**
     * How the calls of a caller ended from one time on.
     *
     * @return array{calls:int,ok:int,refused:int,limited:int,failed:int,last_at:?string,not_answered:list<array>}|null
     */
    public function since(array $caller, int $since): ?array
    {
        $who = RecentCalls::who($caller);
        if (!$this->on || !$this->hasOutcome || $who === []) {
            return null;
        }
        $out = ['calls' => 0, 'ok' => 0, 'refused' => 0, 'limited' => 0, 'failed' => 0];
        $last = null;
        $not = [];
        $query = RecentCalls::only($this->calls(max($since, $this->made($caller))), $who, $this->admins);
        $rows = $query->groupBy('outcome', 'reason', 'service_name', 'table_name', 'verb', 'status_code')->orderByDesc('n')->limit(self::MOST)
            ->get(['outcome', 'reason', 'service_name', 'table_name', 'verb', 'status_code', DB::raw('COUNT(*) as n'), DB::raw('MAX(occurred_at) as last_at')]);
        foreach ($rows as $row) {
            $n = (int)$row->n;
            $outcome = isset($out[$row->outcome]) && $row->outcome !== 'calls' ? $row->outcome : 'failed';
            $out['calls'] += $n;
            $out[$outcome] += $n;
            $last = max($last ?? 0, (int)Time::ts($row->last_at));
            if ($outcome !== 'ok') {
                $not[] = [
                    'outcome' => $outcome, 'reason' => $row->reason, 'service' => (string)$row->service_name, 'table' => $row->table_name,
                    'verb' => (string)$row->verb, 'status' => (int)$row->status_code, 'calls' => $n, 'last_at' => Time::iso(Time::ts($row->last_at)),
                ];
            }
        }

        return $out + ['last_at' => $last === null ? null : Time::iso($last), 'not_answered' => array_slice($not, 0, 20)];
    }

    /**
     * From when on the calls with the number of a caller are its own (GivenAgain).
     *
     * @param array $caller with app_id and user_id
     */
    public function made(array $caller): int
    {
        return $this->made[$caller['app_id'] . '|' . $caller['user_id']] ??= GivenAgain::since($caller);
    }

    /** All calls of this time but those of the admin interface. */
    public function calls(int $from): Builder
    {
        $query = DB::table(RequestLog::TABLE)->where('occurred_at', '>=', Time::fromTs($from))->where('occurred_at', '<=', Time::fromTs($this->until));
        $report = 'DreamFactory\\Core\\Agents\\Support\\RequestLogReport';
        if (class_exists($report) && $this->hasOutcome) {
            $report::withoutConsole($query);
        } elseif ($this->hasConsole) {
            $query->whereRaw('coalesce(console, ?) = ?', [false, false]);
        }

        return $query;
    }

    /** Whether an API runs a script, which can read databases on its own. */
    public function isScript(string $service): bool
    {
        if ($this->scripts === null) {
            $names = !Schema::hasTable('script_config') ? [] : DB::table('service as s')->leftJoin('script_config as c', 'c.service_id', '=', 's.id')
                ->where(static fn (Builder $q) => $q->whereNotNull('c.service_id')->orWhere('s.type', 'api_builder'))->pluck('s.name')->all();
            $this->scripts = array_fill_keys(array_map(static fn ($name): string => strtolower((string)$name), $names), true);
        }

        return isset($this->scripts[strtolower($service)]);
    }
}
