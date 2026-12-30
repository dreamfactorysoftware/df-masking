<?php

namespace DreamFactory\Core\Masking\Drafts;

use DreamFactory\Core\Exceptions\BadRequestException;
use DreamFactory\Core\Masking\Callers\CallerList;
use DreamFactory\Core\Masking\Callers\ColumnPlan;
use DreamFactory\Core\Masking\Callers\Gets;
use DreamFactory\Core\Masking\Callers\Reach;
use DreamFactory\Core\Masking\Support\AccessRules;
use DreamFactory\Core\Masking\Support\CallerColumns;
use DreamFactory\Core\Masking\Support\ColumnGroups;
use DreamFactory\Core\Masking\Support\Subject;

/**
 * What the `data` rows of a draft (system/rule_draft) mean: which columns come how for which role, worked out with the
 * settings of now and the access the draft gives. Nothing is stored.
 */
final class Plan
{
    private const REAL = 'real';
    private const COVERED = 'covered';
    private const HELD = 'held';
    private const FORMAT = 'format:';

    /** Stands for roles that do not exist yet: this and the numbers below. */
    private const NEW_ROLE = 2147483647;

    /** @var array<string,Subject> by ref */
    public readonly array $who;
    public readonly Gets $was;
    public readonly Gets $is;
    /** Access as it is now, and as the draft has it. */
    public readonly Reach $reachWas;
    public readonly Reach $reachIs;
    /** @var list<array> what ColumnPlan::make() was given */
    public readonly array $changes;

    /**
     * @param array $draft Contracts\RulePart::check(); `rights`: rows of role_service_access by ref, as they would be
     * @param array<string,?int> $roles ids by ref, null for a role that is still to be made
     * @throws BadRequestException
     */
    public function __construct(public readonly array $draft, public readonly array $roles)
    {
        $before = AccessRules::stored();
        $reach = $this->reachWas = new Reach();
        $callers = CallerList::all($reach);
        $who = [];
        $names = array_column($draft['roles'] ?? [], 'name', 'ref');
        foreach ($roles as $ref => $id) {
            $as = $id ?? self::NEW_ROLE - count($who);
            $who[$ref] = Subject::role($as);
            $name = $id === null ? (string)($names[$ref] ?? $ref) : (string)$reach->roleName($id);
            $reach = $reach->giving($as, $name, self::rows($draft['rights'][$ref] ?? null) ?? $this->reachWas->accessOf($as));
        }
        $this->who = $who;
        $this->reachIs = $reach;
        $after = clone $before;
        $changes = [];
        foreach (self::byRole($draft) as $ref => $all) {
            foreach (self::bySession($all) as $ai => $columns) {
                $id = (int)$who[$ref]->roleId;
                $name = (string)$reach->roleName($id);
                $caller = ['subject' => Subject::role($id, (bool)$ai), 'switch' => CallerList::roleSwitch($id, (bool)$ai), 'name' => $ai ? "AI with the role $name" : $name];
                $callers[] = $caller;
                $changes[] = ['caller' => $caller, 'values' => null, 'columns' => $this->places($columns), 'links' => null];
            }
        }
        $this->changes = $changes;
        if ($changes !== [] && $this->missing() === []) {
            ColumnPlan::make($before, $after, $callers, $reach, $changes);
        }
        $this->was = new Gets($before, $this->reachWas);
        $this->is = new Gets($after, $reach);
    }

    /** @return array<string,list<array>> the rows by role */
    public static function byRole(array $draft): array
    {
        $out = [];
        foreach ($draft['data'] ?? [] as $row) {
            $out[$row['role']][] = $row;
        }

        return $out;
    }

    /**
     * The rows for a role, and those with `ai` for its AI sessions as well.
     *
     * @return array<int,list<array>> 0: the role, 1: its AI sessions
     */
    private static function bySession(array $rows): array
    {
        return array_filter([$rows, array_values(array_filter($rows, static fn (array $row): bool => !empty($row['ai'])))]);
    }

    /**
     * The same as PATCH data_masking/callers takes it.
     *
     * @param array<string,?int> $roles ids by ref
     * @return array{changes:list<array>} without roles that do not exist
     */
    public static function body(array $draft, array $roles): array
    {
        $changes = [];
        foreach (self::byRole($draft) as $ref => $all) {
            foreach ($roles[$ref] === null ? [] : self::bySession($all) as $ai => $columns) {
                $changes[] = ['who' => CallerList::roleSwitch($roles[$ref], (bool)$ai), 'columns' => array_map(static fn (array $row): array => [
                    'service' => $row['service'], 'table' => $row['table'], 'column' => $row['column'],
                ] + (str_starts_with($row['gets'], self::FORMAT)
                    ? ['values' => ColumnPlan::MASKED, 'format' => substr($row['gets'], strlen(self::FORMAT))]
                    : ['values' => $row['gets'] === self::COVERED ? ColumnPlan::MASKED : $row['gets']]), $columns)];
            }
        }

        return ['changes' => $changes];
    }

    /** @return list<string> what this server cannot store: data, held, format */
    public function missing(): array
    {
        $gets = array_column($this->draft['data'] ?? [], 'gets');

        return array_keys(array_filter([
            'data' => $gets !== [] && !CallerColumns::stored(),
            'held' => in_array(self::HELD, $gets, true) && !CallerColumns::storesHeld(),
            'format' => !CallerColumns::storesFormat() && array_filter($gets, static fn (string $one): bool => str_starts_with($one, self::FORMAT)) !== [],
        ]));
    }

    /** What a caller gets of a column, in the words of a draft. */
    public static function word(string $form): string
    {
        return $form === Gets::MASKED ? self::COVERED : $form;
    }

    /**
     * The tables with columns that do not come real for everybody, and what a role may do there.
     *
     * @param bool $open with the columns nobody has decided about
     * @return list<array{service_id:int,service:string,table:string,places:list<string>}>
     */
    public function tables(string $ref, Reach $reach, bool $open = false): array
    {
        $who = $this->who[$ref];
        $out = [];
        foreach ($reach->tables() as $table) {
            $out[$table['service_id'] . "\0" . $table['table']] = ['service_id' => $table['service_id'], 'service' => $table['service'], 'table' => $table['table'],
                'places' => array_column($table['columns'], 'place')];
        }
        $more = $open ? array_column(ColumnGroups::toDecide($reach->services()), 'place') : [];
        $reach->load($more);
        foreach ([...$more, ...$this->was->places($who), ...$this->is->places($who)] as $place) {
            [$service, $table] = CallerColumns::parts($place);
            $name = $reach->serviceName($service);
            if ($name !== null && $reach->column($place) !== null) {
                $out[$service . "\0" . $table] ??= ['service_id' => $service, 'service' => $name, 'table' => $table, 'places' => []];
                $out[$service . "\0" . $table]['places'][] = $place;
            }
        }

        return array_values(array_map(static fn (array $table): array => ['places' => array_values(array_unique($table['places']))] + $table, $out));
    }

    /** @return array<string,string> place => masked, real, held or format:<format> */
    private function places(array $columns): array
    {
        $out = [];
        foreach ($columns as $row) {
            $id = "{$row['service']}.{$row['table']}.{$row['column']}";
            $service = $this->reachWas->serviceId($row['service']) ?? throw new BadRequestException("'{$row['service']}' is not a database service Data Masking covers.");
            $place = CallerColumns::place($service, $row['table'], $row['column']);
            if ($this->reachWas->column($place) === null) {
                throw new BadRequestException("Column '$id' not found. Scan the service first.");
            }
            $out[$place] = $row['gets'] === self::COVERED ? ColumnPlan::MASKED : $row['gets'];
        }
        $this->reachIs->load(array_map('strval', array_keys($out)));

        return $out;
    }

    /** @return list<object>|null */
    private static function rows(?array $rights): ?array
    {
        return $rights === null ? null : array_map(static fn (array $row): object => (object)($row + ['filters' => null, 'filter_op' => null]), array_values($rights));
    }
}
