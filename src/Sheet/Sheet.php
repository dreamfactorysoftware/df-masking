<?php

namespace DreamFactory\Core\Masking\Sheet;

use DreamFactory\Core\Masking\Callers\Gets;
use DreamFactory\Core\Masking\Callers\Reach;
use DreamFactory\Core\Masking\Support\AccessRules;
use DreamFactory\Core\Masking\Support\Caller;
use DreamFactory\Core\Masking\Support\CallerColumns;
use DreamFactory\Core\Masking\Support\Catalog;
use DreamFactory\Core\Masking\Support\ColumnFormats;
use DreamFactory\Core\Masking\Support\ColumnGroups;
use DreamFactory\Core\Masking\Support\Coverage;
use DreamFactory\Core\Masking\Support\PolicyVersion;
use DreamFactory\Core\Masking\Support\ScanHistory;
use DreamFactory\Core\Masking\Support\Subject;
use DreamFactory\Core\Masking\Support\Tables;
use DreamFactory\Core\Masking\Support\Time;
use DreamFactory\Core\System\Components\ApiRights;
use DreamFactory\Core\System\Components\RoleRights;
use DreamFactory\Core\System\Components\RuleError;
use DreamFactory\Core\System\Components\TableNames;
use Illuminate\Support\Facades\DB;

/**
 * GET system/data_sheet: which personal data every role gets, table by table and kind by kind, who decides about it and
 * what was said. What a role may do is in system/rule_sheet; `by` names the roles that can read the table.
 */
final class Sheet
{
    /** Most entries of `by` in one answer; a server with more is asked about one API at a time. */
    public const MAX_ENTRIES = 100000;

    private readonly Reach $reach;
    private readonly Gets $gets;
    private readonly Kinds $kinds;
    private readonly Subject $you;
    private readonly bool $youSeeAll;

    /** @var array<string,Subject> `role:4`, and `role:4:ai` where AI sessions may get something else */
    private array $callers = [];
    /** @var array<string,string> what a caller gets, as text: equal for those who get the same */
    private array $gotten = [];
    /** @var array<string,bool> whether the person who asks may see the real values a caller gets */
    private array $shown = [];
    /** @var array<string,array<int,array<string,true>>> caller => API => kinds that come real */
    private array $real = [];
    /** @var array<int,array<string,array<string,string>>> API => table => column => place, of columns nobody has decided about */
    private array $open = [];
    private int $entries = 0;

    /** @param list<array> $apis of Coverage::services() */
    private function __construct(private readonly array $apis, private readonly bool $one, private readonly array $roles)
    {
        $this->reach = new Reach($one ? $apis[0]['name'] : null);
        $this->gets = new Gets(AccessRules::stored(), $this->reach);
        $this->kinds = new Kinds($this->gets, $this->reach);
        $this->you = Subject::of(Caller::current());
        $this->youSeeAll = !$this->kinds->hasSingle($this->you)
            && !in_array(false, array_map(fn (string $tier): bool => $this->gets->general($this->you, $tier), Catalog::tiers()), true);
    }

    /** @throws \DreamFactory\Core\Exceptions\RestException 404 `service` or `role` */
    public static function of(?string $service = null, ?int $role = null): array
    {
        $apis = Coverage::services();
        if ($service !== null) {
            $apis = array_values(array_filter($apis, static fn (array $api): bool => $api['name'] === $service));
            if ($apis === []) {
                throw RuleError::of(404, 'service', "There is no database API '$service'.");
            }
        }
        $roles = DB::table('role')->when($role !== null, static fn ($q) => $q->where('id', $role))->orderBy('id')->pluck('id');
        if ($role !== null && $roles->isEmpty()) {
            throw RuleError::of(404, 'role', "There is no role $role.");
        }

        return (new self($apis, $service !== null, $roles->map(static fn ($id): int => (int)$id)->all()))->answer($role);
    }

    private function answer(?int $role): array
    {
        $covered = array_values(array_filter($this->apis, static fn (array $api): bool => $api['covered']));
        $names = array_column($covered, 'name', 'id');
        $waiting = [];
        foreach (ColumnGroups::toDecide($names) as $one) {
            $waiting[$one['service_id']] = ($waiting[$one['service_id']] ?? 0) + 1;
            $this->open[$one['service_id']][$one['table']][$one['column']] = $one['place'];
        }
        $places = [];
        array_walk_recursive($this->open, static function (string $place) use (&$places): void { $places[] = $place; });
        $this->reach->load($places);
        $this->addCallers();

        $personal = [];
        foreach ($this->reach->tables() as $table) {
            $personal[$table['service_id']][$table['table']] = $table['columns'];
        }
        $lookedAt = [];
        foreach ($names === [] ? [] : DB::table(Tables::COLUMN)->whereIn('service_id', array_keys($names))->distinct()->get(['service_id', 'table_name']) as $row) {
            $lookedAt[(int)$row->service_id][(string)$row->table_name] = true;
        }
        $tables = [];
        foreach ($covered as $api) {
            $tables = [...$tables, ...$this->tablesOf($api, $personal[$api['id']] ?? [], $lookedAt[$api['id']] ?? [])];
        }
        $same = $this->sameAsTheRole();
        foreach ($same as $who) {
            unset($this->callers[$who], $this->shown[$who]);
        }

        $said = new Said($names, $this->reach, $this->kinds);
        $yes = $said->yes($role === null ? null : ["role:$role", "role:$role:ai"]);
        $scans = ScanHistory::services(array_keys($names));
        [$deciders, $asked] = [Said::deciders(), Said::asked()];
        $tooLarge = !$this->one && $this->entries > self::MAX_ENTRIES;

        return [
            'version' => 'v' . PolicyVersion::current(),
            'apis' => array_map(static fn (array $api): array => [
                'service' => $api['name'],
                'scanned_at' => Time::iso($scans[$api['id']]['scanned_at'] ?? null),
                'covered_by_masking' => $api['covered'],
                'waiting' => $waiting[$api['id']] ?? 0,
                'deciders' => $deciders[$api['id']] ?? [],
                'asked' => $asked[$api['id']] ?? 0,
            ], $this->apis),
            'tables' => $tooLarge ? [] : array_map(static fn (array $table): array => self::without($table, $same), $tables),
            'roles' => (object)$this->summaries($yes, $names),
            'yes' => $yes,
            'hours' => $said->hours($role === null ? null : ["role:$role", "role:$role:ai"]),
            'you' => ['shown' => (object)($this->shown + ['admins' => $this->youSeeAll])],
            'meta' => ['too_large' => $tooLarge],
        ];
    }

    /** Every role, and its AI sessions unless they get the same for certain. */
    private function addCallers(): void
    {
        foreach ($this->roles as $id) {
            [$role, $ai] = [Subject::role($id), Subject::role($id, true)];
            $this->callers["role:$id"] = $role;
            $differs = $this->kinds->hasSingle($role) || $this->kinds->hasSingle($ai);
            foreach ($differs ? [] : Catalog::tiers() as $tier) {
                $differs = $differs || $this->gets->general($role, $tier) !== $this->gets->general($ai, $tier);
            }
            if ($differs) {
                $this->callers["role:$id:ai"] = $ai;
            }
        }
        $this->gotten = array_fill_keys(array_keys($this->callers), '');
        $this->shown = array_fill_keys(array_keys($this->callers), true);
    }

    /**
     * @param array<string,list<object>> $personal personal columns by table
     * @param array<string,true>         $lookedAt tables the scan has read
     * @return list<array>
     */
    private function tablesOf(array $api, array $personal, array $lookedAt): array
    {
        $names = array_map('strval', array_unique([...array_keys($lookedAt), ...(TableNames::kept($api['name']) ?? [])]));
        natcasesort($names);
        $lower = array_combine(array_map('strtolower', $names), $names);
        $odd = ApiRights::odd($lower);
        $rights = [];
        foreach ($api['is_active'] ? $this->callers : [] as $who => $subject) { // one that is switched off gives nothing to anybody
            $rights[$who] = $rights["role:$subject->roleId"] ?? new ApiRights(RoleRights::of($this->reach->accessOf((int)$subject->roleId)), $api['id'], $lower, $odd);
        }
        $out = [];
        foreach ($names as $name) {
            $small = strtolower($name);
            $readers = array_filter($this->callers, static fn (string $who): bool => isset($rights[$who]) && str_contains($rights[$who]->can($small), RoleRights::READ), ARRAY_FILTER_USE_KEY);
            $out[] = ['service' => $api['name'], 'table' => $name, 'looked_at' => isset($lookedAt[$name])]
                + $this->values($api['id'], $name, $personal[$name] ?? [], $this->open[$api['id']][$name] ?? [], $readers);
        }

        return $out;
    }

    /**
     * @param list<object>          $personal rows of Reach
     * @param array<string,string>  $open     column => place
     * @param array<string,Subject> $readers
     */
    private function values(int $api, string $table, array $personal, array $open, array $readers): array
    {
        $kinds = [];
        foreach ($personal as $column) {
            if (!isset($open[$column->column_name])) {
                $kinds[Kinds::name($column->class)][] = $column;
            }
        }
        $single = array_map(fn (Subject $subject): bool => $this->kinds->singleIn($subject, $api, $table), $readers);
        $found = $part = [];
        // Where one column of several comes as it is stored and another does not: which ones come covered.
        $note = function (string $who, Subject $subject, array $columns, string $gets) use (&$part): string {
            foreach ($gets === Kinds::PART ? $columns : [] as $column) {
                if (!$this->kinds->isReal($subject, $column)) {
                    $part[$who][] = (string)$column->column_name;
                }
            }

            return $gets;
        };
        foreach ($kinds as $kind => $columns) {
            $by = [];
            $tiers = Kinds::tiersOf($columns);
            foreach ($readers as $who => $subject) {
                $by[$who] = $note($who, $subject, $columns, $this->gets($who, $subject, $columns, $tiers, $single[$who], "$api|$table|$kind"));
                if ($by[$who] !== Kinds::COVERED) {
                    $this->real[$who][$api][$kind] = true;
                }
            }
            $found[] = ['kind' => (string)$kind, 'columns' => array_map(static fn (object $c): string => (string)$c->column_name, $columns), 'by' => $by];
        }
        $empty = [];
        $toDecide = array_values(array_filter(array_map(fn (string $place): ?object => $this->reach->column($place), $open)));
        foreach (array_merge($toDecide, ...array_values($kinds)) as $column) {
            $always = ColumnFormats::leavesNothing(ColumnFormats::of($column) ?? 'redact', $column->db_type ?? null);
            foreach ($readers as $who => $subject) {
                $own = $single[$who] ? $this->kinds->formatOf($subject, $column->place) : null;
                if (($own === null ? $always : ColumnFormats::leavesNothing($own, $column->db_type ?? null)) && !$this->kinds->isReal($subject, $column)) {
                    $empty[$who][] = (string)$column->column_name;
                }
            }
        }
        $waits = null;
        if ($open !== []) {
            $columns = $toDecide;
            $tiers = Kinds::tiersOf($columns);
            $waits = ['columns' => array_map('strval', array_keys($open)), 'by' => []];
            foreach ($readers as $who => $subject) {
                $waits['by'][$who] = $note($who, $subject, $columns, $this->gets($who, $subject, $columns, $tiers, $single[$who], "$api|$table|"));
            }
        }
        $held = $nothing = $linked = [];
        foreach (array_filter($single) as $who => $x) {
            $subject = $readers[$who];
            if ([] !== $back = $this->kinds->held($subject, $api, $table)) {
                $held[$who] = $back;
                $this->gotten[$who] .= "$api|$table|held|" . json_encode($back) . "\n";
            }
            if ([] !== $none = $this->kinds->held($subject, $api, $table, Gets::NOTHING)) {
                $nothing[$who] = $none;
                $this->gotten[$who] .= "$api|$table|nothing|" . json_encode($none) . "\n";
            }
            foreach ($this->kinds->linkedKeys($subject, $api, $table) as $kind => $columns) {
                $id = json_encode([$kind, $columns]);
                $linked[$id] ??= ['kind' => $kind, 'columns' => $columns, 'by' => []];
                $linked[$id]['by'][$who] = Kinds::COVERED;
                $this->gotten[$who] .= "$api|$table|key|$id\n";
            }
        }

        // Undecided ones too: somebody new does not get them, and then the same comes.
        $back = array_unique(array_merge(array_map('strval', array_keys($open)), ...array_values($held), ...array_values($nothing)));
        $numbers = array_values(array_filter($back, fn (string $column): bool => $this->hasNumber(CallerColumns::place($api, $table, $column))));

        return ['kinds' => [...$found, ...array_values($linked)], 'open' => $waits, 'held' => $held, 'nothing' => $nothing, 'numbers' => $numbers, 'empty' => $empty, 'part' => $part];
    }

    /** Whether another number comes in place of a column that is held back: rows stay apart and linked. */
    private function hasNumber(string $place): bool
    {
        $row = $this->reach->column($place);

        return $row !== null && ColumnFormats::isNumericKey((string)$row->column_name, $row->db_type ?? null, $row->{ColumnFormats::KEY_KIND} ?? null);
    }

    /** What a caller gets of some columns; remembered for `mask` and for what the person who asks may see. */
    private function gets(string $who, Subject $subject, array $columns, array $tiers, bool $single, string $of): string
    {
        $this->entries++;
        $gets = $this->kinds->by($subject, $columns, $tiers, $single);
        $text = $gets;
        if ($gets === Kinds::PART || $single) {
            $each = array_map(fn (object $c): string => $this->kinds->isReal($subject, $c) ? 'r' : 'c' . $this->kinds->formatOf($subject, $c->place), $columns);
            $text = array_unique($each) === ['c'] || $gets === Kinds::REAL ? $gets : implode(',', $each);
        }
        $this->gotten[$who] .= "$of|$text\n";
        if (!$this->youSeeAll && $gets !== Kinds::COVERED && $this->shown[$who]) {
            foreach ($columns as $column) {
                if ($this->kinds->isReal($subject, $column) && !$this->kinds->isReal($this->you, $column)) {
                    $this->shown[$who] = false;
                    break;
                }
            }
        }

        return $gets;
    }

    /** @return list<string> AI sessions that turned out to get what their role gets */
    private function sameAsTheRole(): array
    {
        return array_values(array_filter(array_keys($this->callers), fn (string $who): bool => str_ends_with($who, ':ai') && $this->gotten[$who] === $this->gotten[substr($who, 0, -3)]));
    }

    /** Maps as objects, also when they are empty, without the callers nothing is to be said about. */
    private static function without(array $table, array $callers): array
    {
        $not = array_flip($callers);
        foreach ($table['kinds'] as &$kind) {
            $kind['by'] = (object)array_diff_key($kind['by'], $not);
        }
        unset($kind);
        if ($table['open'] !== null) {
            $table['open']['by'] = (object)array_diff_key($table['open']['by'], $not);
        }
        $table['held'] = (object)array_diff_key($table['held'], $not);
        $table['nothing'] = (object)array_diff_key($table['nothing'], $not);
        $table['empty'] = (object)array_diff_key($table['empty'], $not);
        $table['part'] = (object)array_diff_key($table['part'], $not);

        return $table;
    }

    /** @return array<string,array{mask:string,yes:int,no_reason:int}> */
    private function summaries(array $yes, array $names): array
    {
        $reasons = $count = [];
        foreach ($yes as $one) {
            $count[$one['who']] = ($count[$one['who']] ?? 0) + 1;
            if ($one['still_so']) {
                $reasons[$one['who']][$one['service']][$one['kind']] = true;
            }
        }
        $out = [];
        foreach (array_keys($this->callers) as $who) {
            $missing = 0;
            foreach ($this->real[$who] ?? [] as $api => $kinds) {
                $missing += count(array_diff_key($kinds, $reasons[$who][$names[$api]] ?? []));
            }
            $out[$who] = ['mask' => substr(hash('sha256', $this->gotten[$who]), 0, 12), 'yes' => $count[$who] ?? 0, 'no_reason' => $missing];
        }

        return $out;
    }
}
