<?php

namespace DreamFactory\Core\Masking\Baselines;

use DreamFactory\Core\Exceptions\BadRequestException;
use DreamFactory\Core\Masking\Callers\CallerList;
use DreamFactory\Core\Masking\Callers\CallerPlan;
use DreamFactory\Core\Masking\Callers\Gets;
use DreamFactory\Core\Masking\Callers\GivenAgain;
use DreamFactory\Core\Masking\Callers\Reach;
use DreamFactory\Core\Masking\Callers\Reasons;
use DreamFactory\Core\Masking\Resources\Handlers\CallersHandler;
use DreamFactory\Core\Masking\Support\AccessRules;
use DreamFactory\Core\Masking\Support\CallerColumns;
use DreamFactory\Core\Masking\Support\Catalog;
use DreamFactory\Core\Masking\Support\Subject;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;

/**
 * Everybody a check about real values speaks of, in one list: who gets real values now, of which
 * columns, and how often each read them in the last 30 days. `kind` and `id` are those PATCH
 * system/data_masking/callers takes, so one PATCH can settle all of them.
 *
 * `still_open`: what the check says once every reader of the list and new keys get masked values, or,
 * with `change`, once exactly that body of PATCH system/data_masking/callers is stored; null when it
 * is met then. Somebody who keeps real values needs a reason on record for that, where the check asks for one
 * (Callers\Reasons): `reason` of a column says whether there is one, `without_reason` for how many there is none. Worked out from the settings that change would leave, so it is what the check says after it.
 */
final class FindingReaders
{
    /** The kinds of callers the ways of Checks::speaksOf() stand for. */
    private const KINDS = [
        Readers::KEY => [CallerList::KEY],
        Readers::AGENT => [CallerList::AGENT, CallerList::AI_ADMIN],
        Readers::SIGNED_IN => [CallerList::PERSON],
        Readers::ADMIN => [CallerList::ADMINS],
    ];

    private function __construct()
    {
    }

    /**
     * @param array|null $change a body of PATCH system/data_masking/callers; nothing is stored
     * @throws BadRequestException for a check that is not about who gets real values
     */
    public static function of(array $baseline, string $control, State $state, ?array $change = null): array
    {
        $found = self::check($baseline, $control, $state);
        $ways = Checks::speaksOf($control) ?? (in_array($control, [Checks::ACCESS_ADMINS_ALL, Checks::ACCESS_GRANT_EXPIRY], true) ? [Readers::ADMIN] : null);
        if ($found === null || $ways === null) {
            $known = array_filter(array_column(Evaluator::controls($baseline, $state), 'id'), static fn (string $id): bool => Checks::speaksOf($id) !== null
                || in_array($id, [Checks::ACCESS_ADMINS_ALL, Checks::ACCESS_GRANT_EXPIRY], true));
            throw new BadRequestException('Send control, one of the checks about who gets real values: ' . implode(', ', $known) . '.');
        }
        $kinds = array_merge(...array_map(static fn (string $way): array => self::KINDS[$way], $ways));
        $only = null;
        if ($control === Checks::ACCESS_ROLES_RESTRICTED) { // about roles, so not about administrators
            $kinds = array_diff($kinds, [CallerList::AI_ADMIN]);
            $only = Catalog::TIER_RESTRICTED;
        }

        $callers = (new CallersHandler())->get();
        $reach = new Reach();
        $reasons = new Reasons(new Gets(AccessRules::stored(), $reach), $reach);
        $readers = [];
        foreach ($callers['callers'] as $caller) {
            if ($caller['active'] && in_array($caller['kind'], $kinds, true) && ($tables = self::tables($caller, $only, $reasons, $reach)) !== []) {
                $readers[] = ['tables' => $tables, 'without_reason' => self::withoutReason($tables)] + $caller;
            }
        }
        [$readers, $from] = self::counted($readers, $state->now);
        usort($readers, static fn (array $a, array $b): int => [$b['reads'] ?? -1, $b['not_known'] ?? -1, $a['name']] <=> [$a['reads'] ?? -1, $a['not_known'] ?? -1, $b['name']]);

        $after = self::check($baseline, $control, self::after($state, $change ?? [
            'changes' => array_map(static fn (array $r): array => ['kind' => $r['kind'], 'id' => $r['id'], 'values' => CallerPlan::MASKED], $readers),
            'new_keys' => CallerPlan::MASKED,
        ]));

        return [
            'control' => $control,
            'status' => $found['status'],
            'code' => $found['code'],
            'readers' => $readers,
            'new_keys' => $callers['new_keys'],
            'still_open' => $after === null || $after['status'] !== 'fail' ? null : array_intersect_key($after, array_flip(['code', 'detail', 'params', 'open_title', 'fix'])),
            'calls_days' => ReadRecord::DAYS,
            'calls_from' => Time::iso($from),
            'calls_since' => RequestLog::starts(),
            'version' => $callers['version'],
        ];
    }

    private static function check(array $baseline, string $control, State $state): ?array
    {
        return array_column(Evaluator::controls($baseline, $state), null, 'id')[$control] ?? null;
    }

    /** The state a body of PATCH callers would leave. */
    private static function after(State $state, array $change): State
    {
        $plan = CallersHandler::rehearsed($change);

        return $state->withRules($plan['after'], $plan['reach']);
    }

    /** @return list<array{service:string,table:string,columns:list<array{name:string,class:?string,reason:bool}>}> what the caller gets real */
    private static function tables(array $caller, ?string $tier, Reasons $reasons, Reach $reach): array
    {
        $who = Subject::fromKey(self::switchOf($caller));
        $out = [];
        foreach ($caller['reads'] as $table) {
            $columns = [];
            foreach ($table['columns'] as $column) {
                // An administrator with a grant gets them all.
                $real = $column['gets'] === CallerPlan::REAL || !empty($caller['people_real']);
                if ($real && ($tier === null || ($column['class'] !== null && Catalog::tierOf($column['class']) === $tier))) {
                    $place = CallerColumns::place((int)$reach->serviceId($table['service']), $table['table'], $column['name']);
                    $columns[] = ['name' => $column['name'], 'class' => $column['class'], 'reason' => $who !== null && $reasons->has($who, $place)];
                }
            }
            if ($columns !== []) {
                $out[] = ['service' => $table['service'], 'table' => $table['table'], 'columns' => $columns];
            }
        }

        return $out;
    }

    /** What the settings of a caller of GET callers are stored under. */
    private static function switchOf(array $caller): string
    {
        return match ($caller['kind']) {
            CallerList::ADMINS => CallerList::SWITCH_ADMINS,
            CallerList::AI_ADMIN => CallerList::SWITCH_AI_ADMINS,
            default => CallerList::roleSwitch((int)$caller['role_id'], $caller['kind'] === CallerList::AGENT),
        };
    }

    private static function withoutReason(array $tables): int
    {
        return count(array_filter(array_merge(...array_column($tables, 'columns')), static fn (array $c): bool => !$c['reason']));
    }

    /**
     * The readers with their calls to these tables, counted as everywhere else: `reads` held personal
     * data, `not_known` are reads of the table where the log does not say. Null for callers the log does
     * not tell apart (AI signed in as an administrator, clients of an MCP server) and without a log.
     *
     * @return array{0:list<array>,1:int} and from when on calls are counted
     */
    private static function counted(array $readers, int $now): array
    {
        $from = $now - ReadRecord::DAYS * 86400;
        $calls = null;
        $again = [];
        try {
            // The key of an agent has its name, that of a role in AI Chat its number.
            $keys = DB::table('app')->where('name', 'like', 'agent:%')->pluck('id', 'name')->all();
            foreach ($readers as &$reader) {
                $reader['app_id'] = str_starts_with($reader['id'], 'chat:') ? (int)substr($reader['id'], 5) : $keys[$reader['id']] ?? null;
            }
            unset($reader);
            $calls = RequestLog::recording() ? self::calls($readers, $from, $now, $again) : null;
        } catch (\Throwable $e) {
            Log::warning('df-masking baselines: the calls of the readers could not be read from the request log: ' . $e->getMessage());
        }
        $out = [];
        foreach ($readers as $reader) {
            $who = self::who($reader);
            $known = $calls !== null && $who !== null;
            $sum = ['reads' => $known ? 0 : null, 'not_known' => $known ? 0 : null];
            $last = 0;
            foreach ($reader['tables'] as &$table) {
                $n = $known ? ($calls[self::key($who)][mb_strtolower($table['service'] . '|' . $table['table'])] ?? ['reads' => 0, 'not_known' => 0, 'last' => 0]) : null;
                $filter = $known ? RequestLog::filter(max($from, $again[self::key($who)] ?? 0), $now, ['service' => $table['service'], 'table' => $table['table']] + $who) : null;
                $table += [
                    'reads' => $n['reads'] ?? null,
                    'not_known' => $n['not_known'] ?? null,
                    'last_read_at' => Time::iso(($n['last'] ?? 0) ?: null),
                    'filter' => $known && $n['reads'] > 0 ? ['personal' => 'any'] + $filter : null,
                    'not_known_filter' => $known && $n['not_known'] > 0 ? ['personal' => 'not_known'] + $filter : null,
                ];
                if ($known) {
                    $sum['reads'] += $n['reads'];
                    $sum['not_known'] += $n['not_known'];
                    $last = max($last, $n['last']);
                }
            }
            unset($table);
            $out[] = array_intersect_key($reader, array_flip(['kind', 'id', 'name', 'role_id', 'role', 'via', 'people', 'people_real', 'values', 'except_restricted', 'shared_with', 'without_reason']))
                + $sum + ['last_read_at' => Time::iso($last ?: null), 'tables' => $reader['tables']];
        }

        return [$out, $from];
    }

    /** How system/request_log finds the calls of a caller. */
    private static function who(array $reader): ?array
    {
        return match (true) {
            $reader['kind'] === CallerList::KEY => ['app_id' => (int)$reader['id'], 'admins' => false],
            $reader['kind'] === CallerList::AGENT && ($reader['app_id'] ?? null) !== null => ['app_id' => (int)$reader['app_id'], 'admins' => false],
            // "user:role"
            $reader['kind'] === CallerList::PERSON => ['user_id' => (int)$reader['id']],
            $reader['kind'] === CallerList::ADMINS => ['admins' => true],
            default => null,
        };
    }

    private static function key(array $who): string
    {
        return isset($who['app_id']) ? 'app:' . $who['app_id'] : (isset($who['user_id']) ? 'user:' . $who['user_id'] : 'admins');
    }

    /**
     * @param array<string,int> $again by caller: when those were made whose number somebody else had before; their calls begin there
     * @return array<string,array<string,array{reads:int,not_known:int,last:int}>>|null caller => "service|table", lower case => calls
     */
    private static function calls(array $readers, int $from, int $until, array &$again): ?array
    {
        $reads = RequestLog::reads();
        if ($reads === null) {
            return null;
        }
        $admins = array_map('intval', DB::table('user')->where('is_sys_admin', true)->pluck('id')->all());
        $people = array_values(array_unique(array_filter(array_map(static fn (array $r): int => $r['kind'] === CallerList::PERSON ? (int)$r['id'] : 0, $readers))));
        $told = array_merge($admins, $people);
        $person = $told === [] ? 'NULL' : 'CASE WHEN user_id IN (' . implode(',', $told) . ') THEN user_id END';
        [$calls, $made] = GivenAgain::divided(static function (string $key, string $human) use ($reads, $from, $until, $person): array {
            $found = [];
            foreach ([$reads::ANY => 'reads', $reads::NOT_KNOWN => 'not_known'] as $kind => $number) {
                $query = $reads::ofKind($reads::counted(DB::table(RequestLog::TABLE))->whereBetween('occurred_at', [Time::carbon($from), Time::carbon($until)]), $kind)
                    ->whereNotNull('table_name')->groupBy('service_name', 'table_name', 'app_id')->groupByRaw($person);
                foreach (array_filter([$key, $human]) as $before) {
                    $query->groupByRaw($before);
                }
                array_push($found, ...$query->get([
                    'service_name', 'table_name', 'app_id', DB::raw("$person as person"), DB::raw("'$number' as counts_as"), DB::raw(($key ?: '0') . ' as key_before'),
                    DB::raw(($human ?: '0') . ' as person_before'), DB::raw('COUNT(*) as n'), DB::raw('MIN(occurred_at) as first_at'), DB::raw('MAX(occurred_at) as last_at'),
                ])->all());
            }

            return $found;
        });
        foreach ([GivenAgain::KEYS => 'app:', GivenAgain::PEOPLE => 'user:'] as $table => $name) {
            foreach ($made[$table] as $id => $at) {
                $again[$name . $id] = $at;
            }
        }
        $out = [];
        foreach ($calls as $row) {
            $who = $row->person === null || $row->person_before ? null : (int)$row->person;
            $admin = $who !== null && in_array($who, $admins, true);
            // A person who sends a key is listed with both, an administrator with neither.
            $names = $admin ? ['admins'] : array_filter([$row->app_id === null || $row->key_before ? null : 'app:' . (int)$row->app_id, $who === null ? null : 'user:' . $who]);
            $table = mb_strtolower($row->service_name . '|' . $row->table_name);
            foreach ($names as $name) {
                $out[$name][$table] ??= ['reads' => 0, 'not_known' => 0, 'last' => 0];
                $out[$name][$table][$row->counts_as] += (int)$row->n;
                $out[$name][$table]['last'] = max($out[$name][$table]['last'], (int)Time::ts($row->last_at));
            }
        }

        return $out;
    }
}
