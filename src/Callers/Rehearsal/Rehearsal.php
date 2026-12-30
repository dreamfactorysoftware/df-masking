<?php

namespace DreamFactory\Core\Masking\Callers\Rehearsal;

use DreamFactory\Core\Masking\Callers\CallerList;
use DreamFactory\Core\Masking\Callers\CallerPlan;
use DreamFactory\Core\Masking\Callers\Gets;
use DreamFactory\Core\Masking\Callers\Reach;
use DreamFactory\Core\Masking\Callers\ScriptReads;
use DreamFactory\Core\Masking\Resources\Handlers\ColumnHandler;
use DreamFactory\Core\Masking\Support\CallerColumns;
use DreamFactory\Core\Masking\Support\Catalog;
use DreamFactory\Core\Masking\Support\ColumnFormats;
use DreamFactory\Core\Masking\Support\JsonType;
use DreamFactory\Core\Masking\Support\Subject;
use DreamFactory\Core\Masking\Support\Tables;
use DreamFactory\Core\Masking\Support\Time;
use Illuminate\Support\Facades\DB;

/**
 * What a planned change does to the programs that call the API: the kinds of calls each caller made
 * lately, one by one, as they are answered now and as they would be then. Worked out from the
 * settings and the request log; no database behind an API is read, and nothing is stored.
 *
 * A kind of call changes when it holds a column that comes otherwise, compares, sorts, groups or looks
 * up by one, or is not answered any more. Where the record does not tell, it is not known, with the
 * reason; it never counts as unchanged.
 */
final class Rehearsal
{
    public const SAME = 'same';
    public const CHANGES = 'changes';
    public const NOT_KNOWN = 'not_known';
    /** No call is recorded lately, and all of them would be. */
    public const UNUSED = 'unused';

    /** In can_read: the caller cannot read the table. */
    public const REFUSED = 'refused';

    /** Why calls are not answered any more. */
    public const KEY_STOPPED = 'key_stopped';
    public const NOT_ALLOWED = 'not_allowed';
    public const OVER_LIMIT = 'over_limit';

    /** Why it is not known, besides those of Kind. */
    public const NO_LOG = 'no_log';
    public const NOT_TOLD_APART = 'not_told_apart';
    public const SIGNS_IN = 'signs_in_with_key';
    public const RECORDS = 'record_filter';
    public const PATH = 'path';

    /** Most callers looked at, columns and kinds of calls listed for each. */
    private const MOST_CALLERS = 60;
    /** Most columns and callers listed in can_read. */
    private const MOST_READ = 100;
    private const MOST_READERS = 100;
    private const MOST_COLUMNS = 300;
    private const MOST_KINDS = 25;

    private const VERBS = ['GET' => 1, 'HEAD' => 1, 'POST' => 2, 'PUT' => 4, 'PATCH' => 8, 'MERGE' => 8, 'DELETE' => 16];

    /** @var array<int,true> keys that would be stopped */
    private array $stopped = [];

    /** @var array<int,array{was:list<object>,is:list<object>}> role id => its rows now and then */
    private array $roles = [];

    private ?LimitRun $limit = null;

    /** @var array<string,true> callers somebody named */
    private array $named = [];

    /** @var array<string,true> callers who get something else as a whole or for a column of their own */
    private array $moved = [];

    /** @var list<string> columns decided about for everybody */
    private array $places = [];

    /** @var array<string,int>|null */
    private ?array $services = null;

    /** @var array<string,array<string,array>> "caller|service|table" => keptMasked() */
    private array $keptMasked = [];

    private ?ScriptReads $scripts = null;

    /** @var array<string,list<string>> "service|table" => places() */
    private array $placesOf = [];

    /**
     * @param list<array> $callers CallerList::all()
     */
    public function __construct(
        private readonly array $callers,
        private readonly Reach $reachWas,
        private readonly Reach $reachIs,
        private readonly Gets $was,
        private readonly Gets $is,
        private readonly Recorded $log,
        private readonly ColumnHandler $masks,
    ) {
    }

    /** @param list<string> $named "kind|id" */
    public function callers(array $named, array $moved): self
    {
        $this->named += array_fill_keys($named, true);
        $this->moved = array_fill_keys(array_map(static fn (array $m): string => self::key($m['caller']), $moved), true);

        return $this;
    }

    /** @param list<string> $places */
    public function columns(array $places): self
    {
        $this->places = $places;

        return $this;
    }

    /** @param list<int> $apps */
    public function stop(array $apps): self
    {
        $this->stopped = array_fill_keys($apps, true);

        return $this;
    }

    /** @param list<object> $rows its role_service_access rows as they would be */
    public function role(int $id, array $was, array $rows): self
    {
        $this->roles[$id] = ['was' => $was, 'is' => $rows];

        return $this;
    }

    public function limit(LimitRun $limit): self
    {
        $this->limit = $limit;

        return $this;
    }

    /** @return array{callers:list<array>,more:int,unchanged:list<array>,can_read:array} */
    public function run(): array
    {
        $signIn = $this->signingIn();
        $found = $rest = [];
        foreach ($this->callers as $caller) {
            $key = self::key($caller);
            if (!$caller['active'] && !isset($this->named[$key])) {
                continue;
            }
            $columns = $this->columnsOf($caller);
            $keys = $this->stoppedFor($caller);
            $role = isset($this->roles[$caller['role_id'] ?? 0]);
            $limited = $this->limit?->concerns($caller) ?? false;
            if ($columns === [] && !$keys && !$role && !$limited && !isset($signIn[$key]) && !isset($this->named[$key])) {
                $rest[] = $caller;
                continue;
            }
            $found[] = [$caller, $columns, $keys, $role, $limited, isset($signIn[$key])];
        }
        usort($found, fn (array $a, array $b): int => isset($this->named[self::key($b[0])]) <=> isset($this->named[self::key($a[0])]));
        $found = array_values($found);
        $this->log->share(min(count($found), self::MOST_CALLERS));
        $out = [];
        foreach (array_slice($found, 0, self::MOST_CALLERS) as $one) {
            $out[] = $this->caller(...$one);
        }
        $rank = array_flip([self::CHANGES, self::NOT_KNOWN, self::SAME, self::UNUSED]);
        usort($out, static fn (array $a, array $b): int => [$rank[$a['verdict']], $b['calls_by'][self::CHANGES] ?? 0, $b['calls'] ?? 0] <=> [$rank[$b['verdict']], $a['calls_by'][self::CHANGES] ?? 0, $a['calls'] ?? 0]);

        return ['callers' => $out, 'more' => max(0, count($found) - self::MOST_CALLERS), 'unchanged' => $this->unchanged($rest, array_slice($found, 0, self::MOST_CALLERS)),
            'can_read' => $this->canRead($found)];
    }

    /**
     * Who may read the columns that change, whether they did lately or not: worked out from the roles and the settings,
     * without the request log. For a role, the sensitive columns of the tables it may read then and not now, or now and
     * not then.
     *
     * `now` and `then`: real, masked, or refused where the caller cannot read the table. `scripts` name the table in
     * their code; of those in `scripts_not_told` it cannot be told what they read. `opens` is only there where it is
     * true: held until now, and then a text in which only addresses and numbers are masked.
     *
     * @param list<array> $found
     */
    private function canRead(array $found): array
    {
        $places = $this->places;
        foreach ($found as [, $columns]) {
            array_push($places, ...array_column($columns, 'place'));
        }
        foreach (array_keys($this->roles) as $role) {
            foreach ($this->reachIs->tables() as $table) {
                if ($this->roleReads($role, 'was', $table['service_id'], $table['table']) !== $this->roleReads($role, 'is', $table['service_id'], $table['table'])) {
                    array_push($places, ...array_column($table['columns'], 'place'));
                }
            }
        }
        $places = array_values(array_unique(array_map('strval', $places)));
        $columns = [];
        foreach (array_slice($places, 0, self::MOST_READ) as $place) {
            $row = $this->reachIs->column($place);
            if ($row === null) {
                continue;
            }
            [$service, $table, $name] = CallerColumns::parts($place);
            $before = $this->reachWas->column($place) ?? $row;
            $class = $row->class ?? $before->class;
            $readers = $by = [];
            foreach ($this->callers as $caller) {
                if (!$caller['active']) {
                    continue;
                }
                $sides = ['now' => $this->gets($caller, $place, false), 'then' => $this->gets($caller, $place, true)];
                if (array_unique($sides) === ['now' => self::REFUSED]) {
                    continue;
                }
                $by[$caller['kind']] ??= ['now' => [], 'then' => []];
                foreach ($sides as $side => $values) {
                    $by[$caller['kind']][$side][$values] = ($by[$caller['kind']][$side][$values] ?? 0) + 1;
                }
                $readers[] = [
                    'kind' => $caller['kind'], 'id' => $caller['id'], 'name' => $caller['name'], 'role_id' => $caller['role_id'],
                    'role' => $caller['role_id'] === null ? null : $this->reachIs->roleName($caller['role_id']),
                ] + $sides + ($sides['then'] === CallerPlan::MASKED && $this->opens($caller['subject'], $place) ? ['opens' => true] : []);
            }
            usort($readers, static fn (array $a, array $b): int => ($a['now'] === $a['then']) <=> ($b['now'] === $b['then']));
            $columns[] = [
                'id' => $this->reachIs->id($place), 'service' => (string)$this->reachIs->serviceName($service), 'table' => $table, 'column' => $name,
                'class' => Catalog::has($class) ? $class : null,
                'by_kind' => (object)$by,
                'callers' => array_slice($readers, 0, self::MOST_READERS), 'more' => max(0, count($readers) - self::MOST_READERS),
                'scripts' => array_map(self::script(...), $this->scripts()->readersOf((string)$this->reachIs->serviceName($service), $table)),
            ];
        }

        return [
            'columns' => $columns, 'more' => max(0, count($places) - self::MOST_READ),
            'scripts_known' => $columns === [] || $this->scripts()->isKnown(),
            'scripts_not_told' => $columns === [] ? [] : array_map(self::script(...), $this->scripts()->notTold()),
        ];
    }

    private function opens(Subject $who, string $place): bool
    {
        return $this->was->form($who, $place) === Gets::HELD && $this->is->form($who, $place) !== Gets::HELD && $this->is->formatOf($who, $place) === 'span';
    }

    private static function script(array $one): array
    {
        return array_intersect_key($one, array_flip(['kind', 'id', 'name', 'why', 'runs_as', 'runs_as_name']));
    }

    private function scripts(): ScriptReads
    {
        return $this->scripts ??= ScriptReads::look($this->reachWas, $this->reachIs);
    }

    /** What a caller gets of a column now, or with the change. */
    private function gets(array $caller, string $place, bool $then): string
    {
        [$service, $table] = CallerColumns::parts($place);
        $name = $this->reachIs->serviceName($service);
        $may = ($caller['services'] === null || in_array($name, $caller['services'], true)) && !($then && $this->stoppedFor($caller))
            && (isset($this->roles[$caller['role_id'] ?? 0]) && !$caller['subject']->admin
                ? $this->reachIs->roleActive($caller['role_id']) && $this->roleReads($caller['role_id'], $then ? 'is' : 'was', $service, $table)
                : $this->reachIs->mayRead($caller['subject'], $service, $table));
        if (!$may) {
            return self::REFUSED;
        }

        return ($then ? $this->is : $this->was)->column($caller['subject'], $place) ? CallerPlan::REAL : CallerPlan::MASKED;
    }

    private function roleReads(int $role, string $side, int $service, string $table): bool
    {
        $path = '_table/' . $table;
        $rows = $this->roles[$role][$side];

        return ((Reach::allows($rows, $service, $path) | Reach::allows($rows, $service, $path . '/{id}')) & self::VERBS['GET']) !== 0;
    }

    /**
     * @param list<array> $columns columnsOf()
     * @param bool $keys its key would be stopped
     */
    private function caller(array $caller, array $columns, bool $keys, bool $role, bool $limited, bool $signsIn): array
    {
        $recorded = $this->log->of($caller);
        $counts = [self::SAME => 0, self::CHANGES => 0, self::NOT_KNOWN => 0];
        $calls = $counts;
        $why = $not = $kinds = [];
        $uses = array_fill(0, count($columns), ['read' => [0, 0], 'not_known' => [0, 0], 'codes' => []]);
        $add = static function (array &$list, string $code, Kind $kind, array $params = []): void {
            $at = $code . json_encode($params);
            $list[$at] ??= ['code' => $code, 'kinds' => 0, 'calls' => 0] + $params;
            $list[$at]['kinds']++;
            $list[$at]['calls'] += $kind->calls;
        };
        $reads = $this->readsMasked($columns, $recorded['kinds'] ?? []);
        foreach ($recorded['kinds'] ?? [] as $kind) {
            $does = $open = [];
            foreach ($this->findsNone($caller, $kind) ? [] : $columns as $i => $column) {
                if ($this->staysOut($caller, $kind, $column)) {
                    continue;
                }
                [$codes, $unknown] = $this->uses($kind, $column, $reads);
                foreach ($codes as $code) {
                    $does[] = $code;
                    $code === Kind::VALUE
                        ? $uses[$i]['read'] = [$uses[$i]['read'][0] + 1, $uses[$i]['read'][1] + $kind->calls]
                        : $uses[$i]['codes'][$code] = [($uses[$i]['codes'][$code][0] ?? 0) + 1, ($uses[$i]['codes'][$code][1] ?? 0) + $kind->calls];
                }
                if ($unknown !== []) {
                    array_push($open, ...$unknown);
                    $uses[$i]['not_known'] = [$uses[$i]['not_known'][0] + 1, $uses[$i]['not_known'][1] + $kind->calls];
                }
            }
            if ($keys) {
                $does[] = self::KEY_STOPPED;
                $add($why, self::KEY_STOPPED, $kind);
            } elseif ($signsIn) {
                $open[] = self::SIGNS_IN;
            }
            if ($role) {
                [$refused, $unknown] = $this->allowed($kind, $caller['role_id']);
                if ($refused !== null) {
                    $does[] = self::NOT_ALLOWED;
                    $add($why, self::NOT_ALLOWED, $kind, ['service' => $kind->service, 'table' => $refused, 'verb' => $kind->verb]);
                } elseif ($unknown !== null) {
                    $open[] = $unknown;
                }
            }
            $status = $does !== [] ? self::CHANGES : ($open !== [] ? self::NOT_KNOWN : self::SAME);
            $counts[$status]++;
            $calls[$status] += $kind->calls;
            if ($status === self::NOT_KNOWN) {
                foreach (array_unique($open) as $code) {
                    $add($not, $code, $kind);
                }
            }
            $kinds[] = ['status' => $status, 'codes' => array_values(array_unique($status === self::NOT_KNOWN ? $open : $does)), 'last_at' => Time::iso($kind->last)] + $kind->wire();
        }
        $limit = $limited ? $this->limit->of($caller) : null;
        // What comes through a server is counted, but the log has it among the calls of others.
        if ($limit !== null && $limit['over'] > 0 && $recorded !== null) {
            $why[] = ['code' => self::OVER_LIMIT, 'kinds' => null, 'calls' => $limit['over']];
        }
        if ($recorded === null) {
            $code = $this->log->on() ? self::NOT_TOLD_APART : self::NO_LOG;
            $not[] = ['code' => $code, 'kinds' => null, 'calls' => null];
            if ($keys) {
                $why[] = ['code' => self::KEY_STOPPED, 'kinds' => null, 'calls' => null];
            }
        }
        $total = array_sum($counts);
        $nothing = $columns === [] && !$keys && !$signsIn && !$role && !($limit !== null && $limit['over'] > 0);
        $verdict = match (true) {
            $counts[self::CHANGES] > 0, $why !== [] => self::CHANGES,
            $nothing && $recorded === null => self::SAME,
            $recorded === null, $counts[self::NOT_KNOWN] > 0 => self::NOT_KNOWN,
            $total === 0 => self::UNUSED,
            default => self::SAME,
        };
        $order = array_flip([self::CHANGES, self::NOT_KNOWN, self::SAME]);
        usort($kinds, static fn (array $a, array $b): int => [$order[$a['status']], $b['calls']] <=> [$order[$b['status']], $a['calls']]);

        return [
            'kind' => $caller['kind'],
            'id' => $caller['id'],
            'name' => $caller['name'],
            'role_id' => $caller['role_id'],
            'role' => $caller['role_id'] === null ? null : $this->reachIs->roleName($caller['role_id']),
            'active' => $caller['active'],
            'people' => $caller['people'],
            'created_by' => $caller['created_by'] ?? null,
            'verdict' => $verdict,
            'kinds' => $recorded === null ? null : ['total' => $total] + $counts,
            'calls' => $recorded['calls'] ?? null,
            'calls_by' => $recorded === null ? null : $calls,
            'calls_from' => $recorded === null ? null : Time::iso($recorded['from']),
            'why' => array_values($why),
            'not_known' => $verdict === self::SAME ? [] : array_values($not),
            'columns' => $this->wire($caller, array_slice($columns, 0, self::MOST_COLUMNS), $uses, $recorded !== null),
            'more_columns' => max(0, count($columns) - self::MOST_COLUMNS),
            'writes' => $this->writes($caller, $columns),
            'limit' => $limit,
            'recorded' => array_slice($kinds, 0, self::MOST_KINDS),
        ];
    }

    /**
     * The columns that come otherwise than now, strictest kinds first.
     *
     * @return list<array{place:string,service:string,row:object,class:string,tier:string,now:?string,then:?string}> now, then: the format, null for the real value
     */
    private function columnsOf(array $caller): array
    {
        $who = $caller['subject'];
        $places = $this->places;
        if (isset($this->moved[self::key($caller)])) {
            foreach ([$this->reachWas, $this->reachIs] as $reach) {
                foreach ($who->admin ? $reach->tables() : $reach->ofRole((int)$who->roleId) as $table) {
                    array_push($places, ...array_column($table['columns'], 'place'));
                }
            }
            array_push($places, ...$this->was->places($who), ...$this->is->places($who));
        }
        if ($places === []) {
            return [];
        }
        $places = array_values(array_unique(array_map('strval', $places)));
        $this->reachWas->load($places);
        $this->reachIs->load($places);
        $order = array_flip(Catalog::ids());
        $out = [];
        foreach ($places as $place) {
            [$service, $table] = CallerColumns::parts($place);
            $name = $this->reachIs->serviceName($service);
            $row = $this->reachIs->column($place);
            if ($row === null || $name === null || ($caller['services'] !== null && !in_array($name, $caller['services'], true)) || !$this->reachIs->mayRead($who, $service, $table)) {
                continue;
            }
            $before = $this->reachWas->column($place) ?? $row;
            $changes = Gets::change($this->was, $this->is, $who, $place);
            [$wasReal, $isReal] = $changes ?? [$this->was->column($who, $place), $this->is->column($who, $place)];
            // formatOf() knows forms of the caller's own; it is null for administrators of whom only some get it real.
            $now = $wasReal ? null : $this->was->formatOf($who, $place) ?? self::format($before, $this->was->classOf($who, $place));
            $then = $isReal ? null : $this->is->formatOf($who, $place) ?? self::format($row, $this->is->classOf($who, $place));
            if ($now === $then && $changes === null) {
                continue;
            }
            $of = $isReal ? $before : $row;
            $class = $of->sensitive ? $of->class : ($isReal ? $this->was : $this->is)->classOf($who, $place);
            $class = Catalog::has($class) ? (string)$class : null;
            $out[] = [$order[$class ?? ''] ?? -1, $this->reachIs->id($place), [
                'place' => $place, 'service' => $name, 'row' => $row, 'before' => $before, 'class' => $class,
                'tier' => Catalog::tierOf((string)$class) ?? Catalog::TIER_RESTRICTED, 'now' => $now, 'then' => $then,
            ]];
        }
        usort($out, static fn (array $a, array $b): int => [$a[0], $a[1]] <=> [$b[0], $b[1]]);

        return array_column($out, 2);
    }

    /** Whether a call finds no record now and none then, so that nothing in its answer changes. */
    private function findsNone(array $caller, Kind $kind): bool
    {
        foreach ($kind->isTable() && $kind->reads() ? $this->keptMasked($caller, $kind->service, (string)$kind->table) : [] as [$row, $was, $is]) {
            if ($kind->findsNone($row, $was) && $kind->findsNone($row, $is)) {
                return true;
            }
        }

        return false;
    }

    /** The same for a column of related records alone. */
    private function staysOut(array $caller, Kind $kind, array $column): bool
    {
        $table = mb_strtolower((string)$column['row']->table_name);
        $by = !$kind->isTable() || $table === mb_strtolower((string)$kind->table) ? null : $kind->relatedBy($table);
        foreach ($by === null ? [] : [$table, (string)$kind->table] as $end) {
            $kept = $this->keptMasked($caller, $kind->service, $end)[$by] ?? null;
            if ($kept !== null && !self::exact($kept[1]) && !self::exact($kept[2])) {
                return true;
            }
        }

        return false;
    }

    /**
     * Columns of a table that the caller gets masked now and then.
     *
     * @return array<string,array{0:object,1:string,2:string}> name in lower case => its row, its tier now and then
     */
    private function keptMasked(array $caller, string $service, string $table): array
    {
        $at = self::key($caller) . '|' . mb_strtolower($service . '|' . $table);
        if (isset($this->keptMasked[$at])) {
            return $this->keptMasked[$at];
        }
        $who = $caller['subject'];
        $id = $this->reachIs->serviceId($service);
        $out = [];
        foreach ($id === null ? [] : $this->places($id, $table) as $place) {
            $tiers = [];
            foreach ([[$this->reachWas, $this->was], [$this->reachIs, $this->is]] as [$reach, $gets]) {
                $row = $reach->column($place);
                $tier = Catalog::tierOf((string)($row?->sensitive ? $row->class : $gets->classOf($who, $place)));
                if ($row === null || $tier === null || $gets->column($who, $place)) {
                    continue 2;
                }
                $tiers[] = $tier;
            }
            $out[mb_strtolower((string)$row->column_name)] = [$row, ...$tiers];
        }

        return $this->keptMasked[$at] = $out;
    }

    /** @return list<string> the columns of a table, read together */
    private function places(int $service, string $table): array
    {
        $at = $service . '|' . mb_strtolower($table);
        if (!isset($this->placesOf[$at])) {
            $this->placesOf[$at] = DB::table(Tables::COLUMN)->where('service_id', $service)->where('table_name', $table)->get(['table_name', 'column_name'])
                ->map(static fn (object $c): string => CallerColumns::place($service, (string)$c->table_name, (string)$c->column_name))->all();
            $this->reachWas->load($this->placesOf[$at]);
            $this->reachIs->load($this->placesOf[$at]);
        }

        return $this->placesOf[$at];
    }

    /** Whether = and IN find a masked column by its real value. */
    private static function exact(string $tier): bool
    {
        return in_array($tier, [Catalog::TIER_IDENTITY, Catalog::TIER_QUASI], true);
    }

    private static function format(object $row, ?string $class): string
    {
        $as = clone $row;
        $as->class = $row->sensitive ? $row->class : $class;

        return Catalog::has($as->class) ? ColumnFormats::of($as) ?? 'redact' : 'redact';
    }

    /** @return array{0:list<string>,1:list<string>} what a kind of call does with a column, and what is not known */
    private function uses(Kind $kind, array $column, array $reads): array
    {
        $here = strcasecmp($kind->service, $column['service']) === 0;
        if ($kind->part === '_proc' || $kind->part === '_func') {
            return [[], $here ? [Kind::ROUTINE] : []];
        }
        if ($kind->part === '_spec') {
            return [[], $here ? [Kind::DESCRIPTION] : []];
        }
        if (!$here) {
            return [[], $this->log->isScript($kind->service) && $this->scripts()->mayRead($kind->service, $column['service'], (string)$column['row']->table_name) ? [Kind::SCRIPT] : []];
        }
        if (!$kind->isTable()) {
            return [[], []];
        }
        $table = mb_strtolower((string)$column['row']->table_name);
        $name = mb_strtolower((string)$column['row']->column_name);
        ['does' => $does, 'unknown' => $unknown] = $kind->usesRelated($table, $name);
        if (($column['now'] === null) !== ($column['then'] === null)) {
            if (!in_array($column['tier'], [Catalog::TIER_IDENTITY, Catalog::TIER_QUASI], true) && $kind->joinsOn($table, $name)) {
                $does[] = Kind::JOIN;
            }
        } else {
            $does = array_values(array_intersect($does, [Kind::VALUE]));
        }
        if (!$kind->recorded && $kind->reads()) {
            $unknown = [Kind::NOT_RECORDED]; // it may have asked for related records too
        }
        if (mb_strtolower((string)$kind->table) === $table) {
            $found = $kind->uses($column['row'], $column['tier']);
            if (($column['now'] === null) === ($column['then'] === null)) {
                // Masked before and after, in another form: what it may be compared with stays.
                $found['does'] = array_values(array_intersect($found['does'], [Kind::VALUE]));
            }
            $does = array_values(array_unique([...$does, ...$found['does']]));
            $unknown = array_values(array_unique([...$unknown, ...$found['unknown']]));
            if ($kind->verb === 'POST' && isset($reads[$column['place']])) {
                $unknown[] = Kind::INSERT;
            }
        }

        return [$does, $unknown];
    }

    /** Columns that will be masked and that the caller also reads: it could send them on in a new record. */
    private function readsMasked(array $columns, array $kinds): array
    {
        $out = [];
        if (array_filter($kinds, static fn (Kind $kind): bool => $kind->verb === 'POST' && $kind->isTable()) === []) {
            return [];
        }
        foreach ($columns as $column) {
            foreach ($column['then'] === null || $column['now'] !== null ? [] : $kinds as $kind) {
                if ($kind->reads() && $kind->isTable() && strcasecmp($kind->service, $column['service']) === 0
                    && strcasecmp((string)$kind->table, (string)$column['row']->table_name) === 0
                    && in_array(Kind::VALUE, $kind->uses($column['row'], $column['tier'])['does'], true)) {
                    $out[$column['place']] = true;
                    break;
                }
            }
        }

        return $out;
    }

    private function wire(array $caller, array $columns, array $uses, bool $known): array
    {
        $out = [];
        foreach ($columns as $i => $column) {
            $row = $column['row'];
            $codes = [];
            foreach ($uses[$i]['codes'] as $code => [$kinds, $calls]) {
                $codes[] = ['code' => $code, 'kinds' => $kinds, 'calls' => $calls];
            }
            $begins = $column['now'] !== null && $column['then'] === null;
            $exact = in_array($column['tier'], [Catalog::TIER_IDENTITY, Catalog::TIER_QUASI], true);
            $out[] = [
                'service' => $column['service'],
                'table' => (string)$row->table_name,
                'column' => (string)$row->column_name,
                'class' => $column['class'],
                'now' => $this->side($column['before'], $column['class'], $column['now']),
                'then' => $this->side($row, $column['class'], $column['then']),
                'read' => $known ? ['kinds' => $uses[$i]['read'][0], 'calls' => $uses[$i]['read'][1]] : null,
                'stops' => $begins ? [] : $codes,
                'starts' => $begins ? $codes : [],
                'not_known' => $known ? ['kinds' => $uses[$i]['not_known'][0], 'calls' => $uses[$i]['not_known'][1]] : null,
                // = and IN with real values, up to 25 at once.
                'finds_exact' => $column['then'] === null || $exact,
                'same_in' => $column['then'] === ColumnFormats::NUMBER ? $this->sameIn($caller, $column['place']) : [],
            ];
        }

        return $out;
    }

    /** @return array{values:string,format:?string,json_type:string,json:mixed} `json` is null where the real value comes: it is never shown */
    private function side(object $row, ?string $class, ?string $format): array
    {
        if ($format === null) {
            return ['values' => CallerPlan::REAL, 'format' => null, 'json_type' => JsonType::of($row->db_type ?? null), 'json' => null];
        }
        $as = clone $row;
        $as->class = $class;

        return ['values' => CallerPlan::MASKED, 'format' => $format] + ($class === null
            ? ['json_type' => JsonType::masked(JsonType::of($row->db_type ?? null), $format), 'json' => null]
            : $this->masks->inJson($as, $class, $format));
    }

    /** @return list<string> other columns in which the caller gets the same number for the same record */
    private function sameIn(array $caller, string $place): array
    {
        $out = [];
        foreach ($this->reachIs->linkedWith($place) as $other) {
            [$service, $table] = CallerColumns::parts($other);
            $row = $this->reachIs->column($other);
            if ($other !== $place && $row !== null && $this->reachIs->mayRead($caller['subject'], $service, $table) && !$this->is->column($caller['subject'], $other)
                && self::format($row, $this->is->classOf($caller['subject'], $other)) === ColumnFormats::NUMBER) {
                $out[] = $this->reachIs->id($other);
            }
        }

        return $out;
    }

    /**
     * Tables with a column the caller will get masked and may write: a masked value that is sent back is left as it
     * is stored by an update, and refused in a new record. `by_id`: false when its records can no longer be found by
     * their id, because that comes masked, so that a change of one by its id is refused.
     *
     * @return list<array{service:string,table:string,updates:bool,inserts:bool,by_id:bool}>
     */
    private function writes(array $caller, array $columns): array
    {
        $out = [];
        foreach ($caller['writes'] ?? true ? $columns : [] as $column) {
            if ($column['then'] === null) {
                continue;
            }
            [$service, $table] = CallerColumns::parts($column['place']);
            $mask = $caller['subject']->admin ? 31 : Reach::allows($this->reachIs->accessOf((int)$caller['role_id']), $service, '_table/' . $table);
            if (($mask & (self::VERBS['POST'] | self::VERBS['PUT'] | self::VERBS['PATCH'])) !== 0) {
                $out[$service . '|' . $table] ??= [
                    'service' => $column['service'], 'table' => $table,
                    'updates' => ($mask & (self::VERBS['PUT'] | self::VERBS['PATCH'])) !== 0, 'inserts' => ($mask & self::VERBS['POST']) !== 0,
                    'by_id' => $this->findsById($caller, $service, $table),
                ];
            }
        }

        return array_values($out);
    }

    /** Whether the caller can name a record of a table by its id: with a stand-in none is found. */
    private function findsById(array $caller, int $service, string $table): bool
    {
        $names = DB::table(Tables::COLUMN)->where('service_id', $service)->where('table_name', $table)->where(ColumnFormats::KEY_KIND, 'primary')->pluck('column_name');
        foreach ($names as $name) {
            $place = CallerColumns::place($service, $table, (string)$name);
            $row = $this->reachIs->column($place);
            $tier = Catalog::tierOf((string)($row?->sensitive ? $row->class : $this->is->classOf($caller['subject'], $place)));
            if (!$this->is->column($caller['subject'], $place) && !in_array($tier, [Catalog::TIER_IDENTITY, Catalog::TIER_QUASI], true)) {
                return false;
            }
        }

        return true;
    }

    /** @return array{0:?string,1:?string} the table (or part) that is refused then and was not, or why it is not known */
    private function allowed(Kind $kind, int $role): array
    {
        $this->services ??= array_map('intval', array_change_key_case(DB::table('service')->pluck('id', 'name')->all()));
        $service = $this->services[strtolower($kind->service)] ?? null;
        $verb = self::VERBS[$kind->verb] ?? null;
        if ($service === null || $verb === null) {
            return [null, null]; // gone already
        }
        ['was' => $was, 'is' => $is] = $this->roles[$role];
        $may = static fn (array $rows, string $component, int $verb): bool => (Reach::allows($rows, $service, $component) & $verb) !== 0;
        if ($kind->part === '') {
            $of = static fn (array $rows): array => array_values(array_map(self::rule(...), array_filter($rows, static fn (object $r): bool => $r->service_id === null || (int)$r->service_id === $service)));
            if ($of($was) == $of($is)) {
                return [null, null];
            }
            $any = array_filter($is, static fn (object $r): bool => ($r->service_id === null || (int)$r->service_id === $service) && ((int)$r->verb_mask & $verb) !== 0);

            return $any === [] ? ['', null] : [null, $may($is, 'any', $verb) ? null : self::PATH];
        }
        $component = $kind->component();
        $one = $kind->byId ? $component . '/1' : $component;
        // A call that was answered was allowed, whatever these rows say about it now.
        if (!$may($is, $one, $verb) && ($may($was, $one, $verb) || !$may($is, $component, $verb))) {
            return [$kind->isTable() ? $kind->table : $component, null];
        }
        if (!$kind->isTable() && in_array($kind->part, ['_table', '_schema', '_spec'], true)) {
            // Its answer names what the role may do.
            $of = static fn (array $rows): array => array_values(array_map(self::rule(...), array_filter($rows, static fn (object $r): bool => $r->service_id === null || (int)$r->service_id === $service)));

            return [null, $of($was) == $of($is) ? null : Kind::DESCRIPTION];
        }
        $related = $kind->isTable() ? $kind->related() : [];
        foreach ($related ?? [] as $table) {
            if ($may($was, '_table/' . $table, 1) && !$may($is, '_table/' . $table, 1)) {
                return [$table, null];
            }
        }
        $filters = static fn (array $rows): array => array_map(
            static fn (string $at): array => array_map(static fn (object $r): string => json_encode([$r->filters ?? null, $r->filter_op ?? null]) ?: '', Reach::ruling($rows, $service, $at)),
            [$one, ...array_map(static fn (string $table): string => '_table/' . $table, $related ?? [])]
        );
        $rules = static function (array $rows): array {
            $all = array_map(self::rule(...), $rows);
            sort($all);

            return $all;
        };
        if ($related === null && $rules($was) != $rules($is)) {
            return [null, Kind::RELATED];
        }

        return [null, $kind->isTable() && $filters($was) !== $filters($is) ? self::RECORDS : null];
    }

    /** @return list<mixed> what counts of an access row */
    private static function rule(object $row): array
    {
        return [$row->service_id === null ? null : (int)$row->service_id, trim((string)$row->component, '/'), (int)$row->verb_mask, (int)$row->requestor_mask, json_encode([$row->filters ?? null, $row->filter_op ?? null])];
    }

    /** Whether the key this caller comes with would be stopped. */
    private function stoppedFor(array $caller): bool
    {
        return $this->stopped !== [] && (isset($this->stopped[$caller['app_id'] ?? 0])
            || (preg_match('/^mcp:\d+:key:(\d+)$/D', $caller['id'], $m) === 1 && isset($this->stopped[(int)$m[1]])));
    }

    /** @return array<string,true> people who sign in with a role they have for one of the stopped keys */
    private function signingIn(): array
    {
        $out = [];
        if ($this->stopped !== []) {
            foreach (DB::table('user_to_app_to_role')->whereIn('app_id', array_keys($this->stopped))->get(['user_id', 'role_id']) as $row) {
                $out[CallerList::PERSON . '|' . $row->user_id . ':' . $row->role_id] = true;
            }
        }

        return $out;
    }

    /**
     * Callers nothing changes for, whom somebody could think of: those with the role of one that changes, and those who
     * read a column that changes for others.
     *
     * @return list<array{kind:string,id:string,name:string,role_id:?int,because:string,values:?string}>
     */
    private function unchanged(array $rest, array $found): array
    {
        $roles = $places = [];
        foreach ($found as [$caller, $columns]) {
            if ($caller['role_id'] !== null) {
                $roles[$caller['role_id']] = true;
            }
            foreach ($columns as $column) {
                $places[$column['place']] = true;
            }
        }
        $out = [];
        foreach ($rest as $caller) {
            $gets = [];
            foreach (array_keys($places) as $place) {
                [$service, $table] = CallerColumns::parts((string)$place);
                if (($caller['services'] === null || in_array($this->reachIs->serviceName($service), $caller['services'], true)) && $this->reachIs->mayRead($caller['subject'], $service, $table)) {
                    $gets[$this->is->column($caller['subject'], (string)$place) ? CallerPlan::REAL : CallerPlan::MASKED] = true;
                }
            }
            $same = $caller['role_id'] !== null && isset($roles[$caller['role_id']]);
            if ($same || $gets !== []) {
                $out[] = [
                    'kind' => $caller['kind'], 'id' => $caller['id'], 'name' => $caller['name'], 'role_id' => $caller['role_id'],
                    'because' => $same ? 'same_role' : 'same_columns', 'values' => $gets === [] ? null : (count($gets) > 1 ? 'mixed' : array_key_first($gets)),
                ];
            }
        }
        usort($out, static fn (array $a, array $b): int => $b['because'] <=> $a['because']);

        return array_slice($out, 0, 100);
    }

    private static function key(array $caller): string
    {
        return $caller['kind'] . '|' . $caller['id'];
    }
}
