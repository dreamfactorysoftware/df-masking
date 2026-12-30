<?php

namespace DreamFactory\Core\Masking\Baselines;

use DreamFactory\Core\Masking\Callers\GivenAgain;
use Illuminate\Database\Query\Builder;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Schema;

/**
 * The reads of personal data as a record: who read which table how often, and when last.
 *
 * Counts the calls RequestLog::reads() counts: answered ones that held personal data, without those of
 * the admin interface. Each call is in one row only. Every number has the filter with which
 * system/request_log lists exactly its calls.
 *
 * Calls from before a key or person was made are of a deleted one that had the same number: they are in rows
 * of their own, without a name.
 */
final class ReadsByCaller
{
    /** Most rows listed. */
    private const MOST = 500;

    public const KEY = 'key';
    public const AGENT = 'agent';
    public const ADMIN = 'admin';
    public const PERSON = 'person';
    /** Neither a key nor a person: what an API answers to everybody. */
    public const NOBODY = 'nobody';

    private function __construct()
    {
    }

    /**
     * `counted`: all of them together; an answer can hold both masked and real fields and is in both.
     * `not_known`: calls that read records without a note of what they held.
     *
     * @return array{counted:?array{reads:int,real:int,masked:int,not_known:int,filter:array},
     *               by_caller:?list<array{kind:string,id:?int,name:?string,service:string,table:?string,reads:int,real:int,masked:int,not_known:int,last_at:?string,gone:bool,deleted:bool,filter:?array}>,
     *               by_caller_more:int}
     */
    public static function capture(int $from, int $until, ?string $service = null): array
    {
        $reads = RequestLog::reads();
        if ($reads === null) {
            return ['counted' => null, 'by_caller' => null, 'by_caller_more' => 0];
        }
        $admins = array_map('intval', DB::table('user')->where('is_sys_admin', true)->pluck('id')->all());
        $only = $service === null ? [] : ['service' => $service];
        $calls = static fn (): Builder => $reads::counted(DB::table(RequestLog::TABLE))
            ->whereBetween('occurred_at', [Time::carbon($from), Time::carbon($until)])
            ->when($service !== null, static fn (Builder $q) => $q->where('service_name', $service));

        // Who signed in matters for administrators, and where no key was sent.
        $list = $admins === [] ? 'NULL' : implode(',', $admins);
        $person = "CASE WHEN app_id IS NULL OR user_id IN ($list) THEN user_id END";
        [$found, $again] = GivenAgain::divided(static function (string $key, string $human) use ($reads, $calls, $person): array {
            $found = [];
            foreach ([$reads::ANY, $reads::NOT_KNOWN] as $kind) {
                $query = $reads::ofKind($calls(), $kind)->groupBy('service_name', 'table_name', 'app_id', 'personal')->groupByRaw($person);
                foreach (array_filter([$key, $human]) as $before) {
                    $query->groupByRaw($before);
                }
                array_push($found, ...$query->get([
                    'service_name', 'table_name', 'app_id', 'personal', DB::raw("$person as person"), DB::raw(($key ?: '0') . ' as key_before'), DB::raw(($human ?: '0') . ' as person_before'),
                    DB::raw('COUNT(*) as n'), DB::raw('MIN(occurred_at) as first_at'), DB::raw('MAX(occurred_at) as last_at'),
                ])->all());
            }

            return $found;
        });
        $rows = [];
        foreach ($found as $row) {
            self::add($rows, $row, $admins);
        }
        $counted = ['reads' => 0, 'real' => 0, 'masked' => 0, 'not_known' => 0];
        foreach ($rows as $row) {
            foreach (array_keys($counted) as $number) {
                $counted[$number] += $row[$number];
            }
        }
        usort($rows, static fn (array $a, array $b): int => [$b['reads'], $b['not_known'], $a['service'], (string)$a['table'], $a['kind'], $a['id']]
            <=> [$a['reads'], $a['not_known'], $b['service'], (string)$b['table'], $b['kind'], $b['id']]);
        $more = max(0, count($rows) - self::MOST);

        return [
            'counted' => $counted + ['filter' => RequestLog::filter($from, $until, $only + ['personal' => $reads::ANY])],
            'by_caller' => self::named(array_slice($rows, 0, self::MOST), $from, $until, $again),
            'by_caller_more' => $more,
        ];
    }

    /** @param list<int> $admins */
    private static function add(array &$rows, object $row, array $admins): void
    {
        $person = $row->person === null ? null : (int)$row->person;
        $admin = $person !== null && in_array($person, $admins, true);
        [$kind, $id, $before] = match (true) {
            $admin && !$row->person_before => [self::ADMIN, $person, false],
            $row->app_id !== null => [self::KEY, (int)$row->app_id, (bool)$row->key_before],
            $person !== null => [self::PERSON, $person, (bool)$row->person_before],
            default => [self::NOBODY, null, false],
        };
        $at = json_encode([$kind, $id, $before, bin2hex((string)$row->service_name), $row->table_name === null ? null : bin2hex((string)$row->table_name)]);
        $rows[$at] ??= [
            'kind' => $kind, 'id' => $id, 'before' => $before, 'listed' => true, 'service' => (string)$row->service_name, 'table' => $row->table_name === null ? null : (string)$row->table_name,
            'reads' => 0, 'real' => 0, 'masked' => 0, 'not_known' => 0, 'last_at' => null,
        ];
        // The number of an administrator now: with admins=false the log leaves these calls out.
        $rows[$at]['listed'] = $rows[$at]['listed'] && !($admin && $kind === self::KEY);
        $n = (int)$row->n;
        if ($row->personal === null) {
            $rows[$at]['not_known'] += $n;
        } else {
            $rows[$at]['reads'] += $n;
            $rows[$at]['masked'] += ((int)$row->personal & 1) !== 0 ? $n : 0;
            $rows[$at]['real'] += ((int)$row->personal & 2) !== 0 ? $n : 0;
        }
        $rows[$at]['last_at'] = max($rows[$at]['last_at'] ?? 0, (int)Time::ts($row->last_at));
    }

    /**
     * Names, whether the API is still there, and the filter of each row.
     *
     * @param array<string,array<int,int>> $again when those were made whose number somebody else had before
     */
    private static function named(array $rows, int $from, int $until, array $again): array
    {
        $ids = static fn (array $kinds): array => array_values(array_unique(array_column(array_filter($rows, static fn (array $r) => in_array($r['kind'], $kinds, true)), 'id')));
        $keys = DB::table('app')->whereIn('id', $ids([self::KEY]))->pluck('name', 'id')->all();
        $agents = self::agents($keys);
        $people = [];
        foreach (DB::table('user')->whereIn('id', $ids([self::ADMIN, self::PERSON]))->get(['id', 'name', 'first_name', 'last_name', 'email']) as $row) {
            $people[(int)$row->id] = State::personName($row);
        }
        $services = self::services();
        $out = [];
        foreach ($rows as $row) {
            $agent = $row['kind'] === self::KEY && !$row['before'] ? $agents[$row['id']] ?? null : null;
            $name = $agent ?? match (true) {
                $row['before'] => null,
                $row['kind'] === self::KEY => isset($keys[$row['id']]) ? (string)$keys[$row['id']] : null,
                default => $people[$row['id']] ?? null,
            };
            $made = $again[$row['kind'] === self::KEY ? GivenAgain::KEYS : GivenAgain::PEOPLE][$row['id']] ?? null;
            $who = match ($row['kind']) {
                self::KEY => ['app_id' => $row['id'], 'admins' => false],
                self::ADMIN => ['user_id' => $row['id']],
                self::PERSON => ['app_id' => 0, 'user_id' => $row['id']],
                default => null,
            };
            // Calls without a table (routines) cannot be asked for by table.
            $filter = $who === null || $row['table'] === null || !$row['listed'] ? null
                : RequestLog::filter($made === null || $row['before'] ? $from : max($from, $made), $row['before'] ? min($until, $made - 1) : $until, ['service' => $row['service'], 'table' => $row['table']] + $who);
            $out[] = [
                'kind' => $agent === null ? $row['kind'] : self::AGENT,
                'id' => $row['id'],
                'name' => $name,
            ] + array_diff_key($row, ['kind' => 1, 'id' => 1, 'before' => 1, 'listed' => 1, 'last_at' => 1]) + [
                'last_at' => Time::iso($row['last_at'] ?: null),
                'gone' => !isset($services[strtolower($row['service'])]),
                // The key or person; `gone` is about the API.
                'deleted' => $name === null && $row['kind'] !== self::NOBODY,
                'filter' => $filter === null || $row['reads'] === 0 ? null : ['personal' => 'any'] + $filter,
                'not_known_filter' => $filter === null || $row['not_known'] === 0 ? null : ['personal' => 'not_known'] + $filter,
            ];
        }

        return $out;
    }

    /** @return array<string,true> names of all APIs there are, lower case */
    public static function services(): array
    {
        return array_fill_keys(array_map(static fn ($name) => strtolower((string)$name), DB::table('service')->pluck('name')->all()), true);
    }

    /** @return array<int,string> id of the key => name of the agent it belongs to */
    private static function agents(array $keys): array
    {
        $ids = [];
        foreach ($keys as $app => $name) {
            if (preg_match('/^agent:(\d+)$/D', (string)$name, $m) === 1) {
                $ids[(int)$app] = (int)$m[1];
            }
        }
        if ($ids === []) {
            return [];
        }
        try {
            $names = Schema::hasTable('agents') ? DB::table('agents')->whereIn('id', $ids)->pluck('name', 'id')->all() : [];
        } catch (\Throwable $e) {
            Log::warning('df-masking baselines: the names of the agents could not be read: ' . $e->getMessage());
            $names = [];
        }

        return array_map(static fn (int $id) => (string)($names[$id] ?? 'agent:' . $id), $ids);
    }
}
