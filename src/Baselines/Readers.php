<?php

namespace DreamFactory\Core\Masking\Baselines;

use DreamFactory\Core\Masking\Callers\CallerList;
use DreamFactory\Core\Masking\Callers\Gets;
use DreamFactory\Core\Masking\Callers\Reach;
use DreamFactory\Core\Masking\Support\AccessRules;
use DreamFactory\Core\Masking\Support\CallerColumns;
use DreamFactory\Core\Masking\Support\Catalog;
use DreamFactory\Core\Masking\Support\ColumnGroups;
use DreamFactory\Core\Masking\Support\EffectiveValues;
use DreamFactory\Core\Masking\Support\Subject;
use Illuminate\Support\Facades\DB;

/**
 * Who can read columns masking knows as sensitive (masked or to review), by the way they come in:
 * with a key, as an agent, signed in, or as an administrator, and what they get.
 *
 * Read from the settings, for active keys, roles, people and services (Callers\Reach); what they get
 * is decided by EffectiveValues. Holds names and counts, never a key.
 */
final class Readers
{
    public const KEY = 'key';
    public const AGENT = 'agent';
    public const SIGNED_IN = 'signed_in';
    public const ADMIN = 'admin';

    public const MASKED = 'masked';
    public const REAL = 'real';
    /** Real values, with restricted classes masked. */
    public const PARTLY = 'partly';

    /** An AI client of an MCP server signed in as an administrator. */
    public const VIA_MCP_ADMIN = 'mcp_admin';

    /** Most tables named for one reader. */
    private const MOST_TABLES = 200;

    // Verbs as in role_service_access.verb_mask: POST, PUT and PATCH; DELETE.
    private const WRITE_MASK = 2 | 4 | 8;
    private const DELETE_MASK = 16;

    private readonly Reach $reach;

    private readonly Gets $gets;

    private readonly EffectiveValues $values;

    /** @var list<array>|null ColumnGroups::toDecide() */
    private ?array $waiting = null;

    /**
     * @param string|null $service only what they read of this database
     * @param AccessRules|null $rules settings that are not stored; null: those that are
     * @throws \Throwable when a table cannot be read
     */
    public function __construct(?string $service = null, ?AccessRules $rules = null)
    {
        $this->reach = new Reach($service);
        $this->gets = new Gets($rules ?? AccessRules::stored(), $this->reach);
        $this->values = $rules === null ? EffectiveValues::live() : EffectiveValues::with($rules);
    }

    /**
     * Keys that read sensitive columns, agents' keys included: how many of them get them masked.
     *
     * @return array{masked:int,total:int}
     */
    public function keys(): array
    {
        $out = ['masked' => 0, 'total' => 0];
        foreach ($this->list([self::KEY, self::AGENT]) as $reader) {
            if (in_array($reader['via'], [CallerList::VIA_MCP_KEY, CallerList::VIA_MCP_PERSON, self::VIA_MCP_ADMIN], true)) {
                continue; // no key of its own
            }
            $out['total']++;
            $out['masked'] += $reader['values'] === self::MASKED ? 1 : 0;
        }

        return $out;
    }

    /** @return list<string> the ways in which at least one reader gets some real values */
    public function waysToRealValues(): array
    {
        return array_values(array_unique(array_column(array_filter($this->list(), static fn (array $r): bool => $r['values'] !== self::MASKED), 'way')));
    }

    /**
     * One entry per reader and role, for an agent one per way it signs in (`via`). `key`: the key an
     * agent uses, or null; `people`: who has the key, owns the agent or signs in, by name; `exceptions`:
     * single columns that come otherwise than the reader gets them in general. With $reads also `reads`: each table
     * with these columns, by what the reader gets of them ({service, table, real, masked}), at most MOST_TABLES;
     * `tables` is the number of all; and `waiting`, columns nobody decided about that come as they are stored,
     * with `to_check`, the number of all in the group `decide` that do;
     * and `changes`, in which of these tables the reader can add or change rows, and in which delete them.
     *
     * @param list<string>|null $ways
     * @return list<array{way:string,name:string,key:?string,role:?string,masked_in_every_mode:bool,values:string,tables:int,databases:list<string>,people:list<string>,via:?string,classes:list<array>,exceptions:list<array{column:string,values:string}>}>
     */
    public function list(?array $ways = null, bool $reads = false): array
    {
        $ways ??= [self::KEY, self::AGENT, self::SIGNED_IN, self::ADMIN];
        $kinds = [CallerList::KEY => self::KEY, CallerList::AGENT => self::AGENT, CallerList::PERSON => self::SIGNED_IN];
        $out = [];
        $callers = CallerList::all($this->reach);
        // Keys and agents by the name of the key, then the AI clients of MCP servers, then people.
        $rank = static fn (array $c): array => $c['kind'] === CallerList::PERSON ? [2, ''] : ($c['kind'] === CallerList::AGENT && $c['app_id'] === null ? [1, ''] : [0, $c['key'] ?? $c['name']]);
        usort($callers, static fn (array $a, array $b): int => $rank($a) <=> $rank($b));
        foreach ($callers as $caller) {
            $way = $kinds[$caller['kind']] ?? null;
            if ($caller['active'] && in_array($way, $ways, true) && ($reader = $this->reader($way, $caller)) !== null) {
                $out[] = $reader + ($reads ? ['reads' => $this->reads($caller['subject'], $this->tablesOf($caller)), ...$this->waiting($caller), 'changes' => $this->changesOf($caller)] : []);
            }
        }
        if (in_array(self::AGENT, $ways, true) && $this->reach->tables() !== [] && DB::table('service')->where('type', 'mcp')->where('is_active', true)->exists()) {
            // Administrators sign in to an MCP server too.
            $all = array_filter($callers, static fn (array $c) => $c['kind'] === CallerList::AI_ADMIN);
            $writable = $reads ? CallerList::writableByMcp() : [];
            $tools = array_filter($this->reach->tables(), static fn (array $t) => $writable === null || in_array($t['service'], $writable, true));
            foreach ($all as $caller) {
                $real = array_map(fn (object $row): bool => $this->values->getsReal(Subject::admin((int)$row->id, true), null), self::withoutRole(true));
                $out[] = [
                    'way' => self::AGENT, 'name' => $caller['name'], 'key' => null, 'role' => null,
                    'masked_in_every_mode' => $this->values->maskedAlways($caller['subject']),
                    'values' => $this->byColumn($caller['subject'], $this->reach->tables()) ?? (in_array(true, $real, true) ? (in_array(false, $real, true) ? self::PARTLY : self::REAL) : self::MASKED),
                    'tables' => count($this->reach->tables()), 'databases' => self::databases($this->reach->tables()),
                    'people' => $caller['people'], 'via' => self::VIA_MCP_ADMIN, 'classes' => self::classes($this->reach->tables()), 'exceptions' => $this->exceptions($caller['subject']),
                ] + ($reads ? ['reads' => $this->reads($caller['subject'], $this->reach->tables()), ...$this->waiting($caller), 'changes' => self::changes($tools, $tools)] : []);
            }
        }
        if (in_array(self::ADMIN, $ways, true) && $this->reach->tables() !== []) {
            foreach (self::withoutRole(true) as $row) {
                $who = Subject::admin((int)$row->id);
                $name = State::personName($row);
                $out[] = [
                    'way' => self::ADMIN, 'name' => $name, 'key' => null, 'role' => null, 'masked_in_every_mode' => $this->values->maskedAlways($who),
                    'values' => $this->byColumn($who, $this->reach->tables()) ?? $this->values($who, Catalog::tiers()),
                    'tables' => count($this->reach->tables()),
                    'databases' => self::databases($this->reach->tables()),
                    'people' => [$name], 'via' => null, 'classes' => self::classes($this->reach->tables()), 'exceptions' => $this->exceptions($who),
                ] + ($reads ? ['reads' => $this->reads($who, $this->reach->tables()), ...$this->waiting(['subject' => $who, 'services' => null]), 'changes' => self::changes($this->reach->tables(), $this->reach->tables())] : []);
            }
        }

        return array_values(array_filter($out));
    }

    /**
     * Active people who are no administrators and have no role of their own: signed in, they get
     * the role of the key they use, or nothing. The first $limit by name, and how many there are:
     * an instance people can register with may have a great many.
     *
     * @return array{users_without_role:list<string>,users_without_role_total:int}
     */
    public static function peopleWithoutRole(int $limit): array
    {
        $names = array_map(static fn (object $row) => State::personName($row), self::withoutRole(false, $limit));

        return [
            'users_without_role' => $names,
            'users_without_role_total' => count($names) < $limit ? count($names) : self::roleless(false)->count(),
        ];
    }

    /** @return list<object> */
    private static function withoutRole(bool $admins, ?int $limit = null): array
    {
        return self::roleless($admins)
            ->when($limit !== null, static fn ($q) => $q->limit($limit))
            ->orderBy('name')->orderBy('id')
            ->get(['id', 'name', 'first_name', 'last_name', 'email'])->all();
    }

    private static function roleless(bool $admins): \Illuminate\Database\Query\Builder
    {
        return DB::table('user')
            ->where('is_sys_admin', $admins)
            ->where('is_active', true)
            ->whereNotExists(static function ($q): void {
                $q->select(DB::raw(1))->from('user_to_app_to_role')->whereColumn('user_to_app_to_role.user_id', 'user.id');
            });
    }

    /** @return list<array> tables with these columns the caller can read, see Reach */
    private function tablesOf(array $caller): array
    {
        $tables = $this->reach->ofRole($caller['role_id']);

        return $caller['services'] === null ? $tables : array_filter($tables, static fn (array $t) => in_array($t['service'], $caller['services'], true));
    }

    /**
     * Where a key, an agent or a person can change what they read: what the role allows, and with an MCP server
     * only when that has tools that write.
     */
    private function changesOf(array $caller): array
    {
        $write = $delete = [];
        $rows = ($caller['writes'] ?? true) ? $this->reach->accessOf($caller['role_id']) : [];
        foreach ($rows === [] ? [] : $this->tablesOf($caller) as $table) {
            $path = '_table/' . $table['table'];
            $mask = Reach::allows($rows, $table['service_id'], $path) | Reach::allows($rows, $table['service_id'], $path . '/{id}');
            if (($mask & self::WRITE_MASK) !== 0) {
                $write[] = $table;
            }
            if (($mask & self::DELETE_MASK) !== 0) {
                $delete[] = $table;
            }
        }

        return self::changes($write, $delete);
    }

    /** @return array{write:list<string>,delete:list<string>,write_tables:int,delete_tables:int} at most MOST_TABLES names each */
    private static function changes(array $write, array $delete): array
    {
        $names = static fn (array $tables): array => array_map(
            static fn (array $t): string => $t['service'] . '.' . $t['table'],
            array_slice(array_values($tables), 0, self::MOST_TABLES)
        );

        return ['write' => $names($write), 'delete' => $names($delete), 'write_tables' => count($write), 'delete_tables' => count($delete)];
    }

    /** @return list<array{service:string,table:string,real:list<string>,masked:list<string>}> */
    private function reads(Subject $who, array $tables): array
    {
        $out = [];
        foreach (array_slice(array_values($tables), 0, self::MOST_TABLES) as $table) {
            $gets = [self::REAL => [], self::MASKED => []];
            foreach ($table['columns'] as $column) {
                $gets[$this->gets->column($who, $column->place) ? self::REAL : self::MASKED][] = (string)$column->column_name;
            }
            $out[] = ['service' => $table['service'], 'table' => $table['table']] + $gets;
        }

        return $out;
    }

    /**
     * Columns that wait for a decision and come as they are stored: `waiting` names those that are probably personal, as
     * service.table.column, `to_check` counts all of the group `decide`.
     *
     * @return array{waiting:list<string>,to_check:int}
     */
    private function waiting(array $caller): array
    {
        $this->waiting ??= ColumnGroups::toDecide($this->reach->services());
        $this->reach->load(array_column($this->waiting, 'place'));
        $all = array_values(array_filter($this->waiting, fn (array $one): bool => ($caller['services'] === null || in_array($one['service'], $caller['services'], true))
            && $this->reach->mayRead($caller['subject'], $one['service_id'], $one['table']) && $this->gets->column($caller['subject'], $one['place'])
            && !$this->gets->isAnswered($caller['subject'], $one['place'])));

        return [
            'waiting' => array_map(static fn (array $one): string => $one['service'] . '.' . $one['table'] . '.' . $one['column'], ColumnGroups::probable($all)),
            'to_check' => count($all),
        ];
    }

    private function reader(string $way, array $caller): ?array
    {
        $tables = $this->tablesOf($caller);
        if ($tables === []) {
            return null;
        }

        return [
            'way' => $way,
            'name' => $caller['name'],
            'key' => $caller['key'],
            'role' => $this->reach->roleName($caller['role_id']),
            'masked_in_every_mode' => $this->values->maskedAlways($caller['subject']),
            'values' => $this->byColumn($caller['subject'], $tables) ?? $this->values($caller['subject'], array_values(array_unique(array_merge(...array_column($tables, 'tiers'))))),
            'tables' => count($tables),
            'databases' => self::databases($tables),
            'people' => $caller['people'],
            'created_by' => $caller['created_by'] ?? null,
            'via' => $caller['via'],
            'classes' => self::classes($tables),
            'exceptions' => $this->exceptions($caller['subject'], $caller['services']),
        ];
    }

    /** What somebody with columns of their own gets of these tables, taken together; null for all others. */
    private function byColumn(Subject $who, array $tables): ?string
    {
        if (!$this->values->hasColumns($who)) {
            return null;
        }
        $real = [];
        foreach ($tables as $table) {
            foreach ($table['columns'] as $column) {
                $real[(int)$this->gets->column($who, $column->place)] = true;
            }
        }

        return count($real) > 1 ? self::PARTLY : (isset($real[1]) ? self::REAL : self::MASKED);
    }

    /** @return list<array{column:string,values:string}> */
    private function exceptions(Subject $who, ?array $services = null): array
    {
        $out = [];
        foreach ($this->gets->exceptions($who) as $place) {
            if ($services === null || in_array($this->reach->serviceName(CallerColumns::parts($place)[0]), $services, true)) {
                $out[] = ['column' => $this->reach->id($place), 'values' => $this->gets->column($who, $place) ? self::REAL : self::MASKED];
            }
        }

        return $out;
    }

    /** @return list<array{class:?string,label:string,columns:int}> what these tables hold, national ids first */
    private static function classes(array $tables): array
    {
        $n = [];
        foreach ($tables as $table) {
            foreach ($table['columns'] as $column) {
                $class = Catalog::has($column->class) ? (string)$column->class : '';
                $n[$class] = ($n[$class] ?? 0) + 1;
            }
        }
        $order = array_flip(['', ...Catalog::ids()]);
        uksort($n, static fn (string $a, string $b) => $order[$a] <=> $order[$b]);

        return array_map(
            static fn (string $class, int $columns) => ['class' => $class === '' ? null : $class, 'label' => $class === '' ? 'Not classified' : Catalog::label($class), 'columns' => $columns],
            array_map('strval', array_keys($n)),
            $n
        );
    }

    /** @param list<string> $tiers tiers among the columns the caller reaches */
    private function values(Subject $who, array $tiers): string
    {
        return match ($this->values->getsAll($who, $tiers)) {
            true => self::REAL,
            false => self::MASKED,
            null => self::PARTLY,
        };
    }

    /** @return list<string> */
    private static function databases(array $tables): array
    {
        $names = array_values(array_unique(array_column($tables, 'service')));
        sort($names);

        return $names;
    }
}
