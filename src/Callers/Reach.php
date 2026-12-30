<?php

namespace DreamFactory\Core\Masking\Callers;

use DreamFactory\Core\Masking\Support\CallerColumns;
use DreamFactory\Core\Masking\Support\Catalog;
use DreamFactory\Core\Masking\Support\ColumnFormats;
use DreamFactory\Core\Masking\Support\ColumnGroups;
use DreamFactory\Core\Masking\Support\Coverage;
use DreamFactory\Core\Masking\Support\LinkedColumns;
use DreamFactory\Core\Masking\Support\Subject;
use DreamFactory\Core\Masking\Support\Tables;
use Illuminate\Support\Facades\DB;

/**
 * Which tables with sensitive columns (masked or to review) a role can read: DreamFactory would let
 * its API calls GET them (Session::getServicePermissions). Row filters of a role do not count, they
 * limit rows and not columns.
 */
final class Reach
{
    private const GET_MASK = 1;
    private const API_MASK = 1;

    /** @var array<int,string> service id => name */
    private array $services = [];
    /** @var list<array{service_id:int,service:string,table:string,tiers:list<string>,columns:list<object>}> */
    private array $tables = [];
    /** @var array<int,array{name:string,active:bool}> */
    private array $roles = [];
    /** @var array<int,list<object>> role id => role_service_access rows */
    private array $rows = [];
    /** @var array<int,list<int>> role id => places in $tables */
    private array $reached = [];
    /** @var array<string,object|null> place => dm_column row, null: there is no such column (any more) */
    private array $columns = [];
    /** @var array<int,array<string,array>> service id => place => entry of ColumnGroups::toDecide() */
    private array $open = [];
    private ?LinkedColumns $linked = null;
    private readonly ?string $table;

    /** @throws \Throwable when a table cannot be read */
    public function __construct(?string $service = null, ?string $table = null)
    {
        $this->table = $table;
        foreach (Coverage::covered(true) as $s) {
            if ($service === null || strcasecmp($s['name'], $service) === 0) {
                $this->services[$s['id']] = $s['name'];
            }
        }
        $found = $this->services === [] ? [] : DB::table(Tables::COLUMN)
            ->whereIn('service_id', array_keys($this->services))
            ->whereIn('verdict', ['masked', 'review'])
            ->when($table !== null, static fn ($q) => $q->where('table_name', $table))
            ->orderBy('table_name')->orderBy('ordinal')->orderBy('id')
            ->get(self::fields());
        $this->arrange($found);
        foreach (DB::table('role')->orderBy('name')->get(['id', 'name', 'is_active']) as $role) {
            $this->roles[(int)$role->id] = ['name' => (string)$role->name, 'active' => (bool)$role->is_active];
        }
        foreach (DB::table('role_service_access')->get(['role_id', 'service_id', 'component', 'verb_mask', 'requestor_mask']) as $row) {
            $this->rows[(int)$row->role_id][] = $row;
        }
    }

    /** @param iterable<object> $rows dm_column rows of sensitive columns, by table and place in it */
    private function arrange(iterable $rows): void
    {
        $tables = [];
        foreach ($rows as $row) {
            $id = (int)$row->service_id;
            $key = $id . '|' . $row->table_name;
            $tables[$key] ??= ['service_id' => $id, 'service' => $this->services[$id], 'table' => (string)$row->table_name, 'tiers' => [], 'columns' => []];
            $this->keep($row);
            $tables[$key]['tiers'][$row->tier] = $row->tier;
            $tables[$key]['columns'][] = $row;
        }
        // What identifies a person first: the order of the classes, national ids at the top.
        $order = array_flip(Catalog::ids());
        foreach ($tables as &$t) {
            $t['tiers'] = array_values($t['tiers']);
            usort($t['columns'], static fn (object $a, object $b) => ($order[$a->class ?? ''] ?? -1) <=> ($order[$b->class ?? ''] ?? -1));
        }
        unset($t);
        usort($tables, static fn (array $a, array $b) => ($order[$a['columns'][0]->class ?? ''] ?? -1) <=> ($order[$b['columns'][0]->class ?? ''] ?? -1)
            ?: strcmp($a['service'], $b['service']) ?: strcmp($a['table'], $b['table']));
        $this->tables = $tables;
    }

    /**
     * The same with other decisions about single columns: what the settings would be.
     *
     * @param array<string,array<string,mixed>> $changes place => values of the dm_column row
     */
    public function deciding(array $changes): self
    {
        $this->load(array_map('strval', array_keys($changes)));
        $out = clone $this;
        $rows = [];
        foreach ($this->tables as $table) {
            foreach ($table['columns'] as $row) {
                $rows[$row->place] = $row;
            }
        }
        foreach ($changes as $place => $values) {
            $row = $this->columns[$place] ?? null;
            if ($row !== null) {
                $row = clone $row;
                foreach ($values as $name => $value) {
                    $row->$name = $value;
                }
                $out->keep($row);
                $rows[$place] = $row;
            }
        }
        $out->arrange(array_filter($rows, static fn (object $row): bool => $row->sensitive));
        $out->reached = $out->open = [];
        foreach (array_keys($changes) as $place) { // decided there
            $out->settled[(string)$place] = true;
        }

        return $out;
    }

    /**
     * The same with other access of a role, also of one that does not exist yet: what a draft would give it (Drafts\Plan).
     *
     * @param list<object> $rows role_service_access rows
     */
    public function giving(int $roleId, string $name, array $rows): self
    {
        $out = clone $this;
        $out->roles[$roleId] = ['name' => $name, 'active' => $this->roles[$roleId]['active'] ?? true];
        $out->rows[$roleId] = $rows;
        $out->reached = [];

        return $out;
    }

    /** What these rows of role_service_access allow API calls to do with a component of a service, as verb mask. */
    public static function allows(array $rows, int $serviceId, string $component): int
    {
        return array_reduce(self::ruling($rows, $serviceId, $component), static fn (int $mask, object $row): int => $mask | (int)$row->verb_mask, 0);
    }

    /**
     * The rows that decide: those for exactly the component, else the wildcards that fit it ("*" is one), else those
     * for every service.
     *
     * @return list<object>
     */
    public static function ruling(array $rows, int $serviceId, string $component): array
    {
        $found = [];
        foreach ($rows as $row) {
            if (((int)$row->requestor_mask & self::API_MASK) === 0) {
                continue;
            }
            $given = trim((string)$row->component, '/'); // "_table/members/" is "_table/members", as in Role
            $star = strpos($given, '*');
            if ($row->service_id === null) {
                $rank = $given === '*' ? 2 : null;
            } elseif ((int)$row->service_id !== $serviceId) {
                $rank = null;
            } else {
                $rank = match (true) {
                    strcasecmp($component, $given) === 0 => 0,
                    // "*" as well: DreamFactory adds up what it and "_table/*" allow.
                    $star !== false && strcasecmp(substr($component . '/', 0, $star) . '*', $given) === 0 => 1,
                    default => null,
                };
            }
            if ($rank !== null) {
                $found[$rank][] = $row;
            }
        }
        ksort($found);

        return $found === [] ? [] : reset($found);
    }

    /** @return list<object> role_service_access rows */
    public function accessOf(int $roleId): array
    {
        return $this->rows[$roleId] ?? [];
    }

    /** @return list<string> */
    private static function fields(): array
    {
        return array_values(array_unique(['id', 'service_id', 'table_name', 'column_name', 'verdict', 'class', 'tier', 'source', 'examples', 'db_type', ...ColumnFormats::columns()]));
    }

    /** Adds `place`, `sensitive` (masked or to review) and the tier of the class. */
    private function keep(object $row): void
    {
        $row->sensitive = in_array($row->verdict, ['masked', 'review'], true);
        $row->tier = $row->sensitive ? Catalog::tierOf((string)$row->class) ?? Catalog::TIER_RESTRICTED : null;
        $row->place = CallerColumns::place((int)$row->service_id, (string)$row->table_name, (string)$row->column_name);
        $this->columns[$row->place] = $row;
    }

    /** Takes over a dm_column row somebody has read already; gives its place. */
    public function know(object $row): string
    {
        $row = clone $row;
        $this->keep($row);

        return $row->place;
    }

    /** Any column of a covered database, sensitive or not; null when there is no such column. */
    public function column(string $place): ?object
    {
        if (!array_key_exists($place, $this->columns)) {
            $this->load([$place]);
        }

        return $this->columns[$place];
    }

    /** @param list<string> $places read together, for column() */
    public function load(array $places): void
    {
        $tables = [];
        foreach ($places as $place) {
            $place = (string)$place;
            if (!array_key_exists($place, $this->columns)) {
                $this->columns[$place] = null;
                [$service, $table] = CallerColumns::parts($place);
                if (isset($this->services[$service])) {
                    $tables[$service][$table] = true;
                }
            }
        }
        foreach ($tables as $service => $names) {
            foreach (array_chunk(array_map('strval', array_keys($names)), 200) as $chunk) {
                foreach (DB::table(Tables::COLUMN)->where('service_id', $service)->whereIn('table_name', $chunk)->get(self::fields()) as $row) {
                    // One that is there already stays: it may carry a decision that is only tried out (deciding()).
                    if (!isset($this->columns[CallerColumns::place((int)$row->service_id, (string)$row->table_name, (string)$row->column_name)])) {
                        $this->keep($row);
                    }
                }
            }
        }
    }

    /** @var array<string,true> places that are decided in deciding() */
    private array $settled = [];

    /** Whether somebody still has to decide about a column (ColumnGroups::DECIDE). */
    public function isOpen(string $place): bool
    {
        return $this->toDecide($place) !== null;
    }

    /** @return array|null the entry of ColumnGroups::toDecide(); null for a column nobody has to decide about */
    public function toDecide(string $place): ?array
    {
        $service = CallerColumns::parts($place)[0];
        if (!isset($this->services[$service]) || isset($this->settled[$place])) {
            return null;
        }
        $this->open[$service] ??= array_column(ColumnGroups::toDecide([$service => $this->services[$service]], $this->table), null, 'place');

        return $this->open[$service][$place] ?? null;
    }

    /** The database and the table this is limited to, or everything. */
    public function covers(string $place): bool
    {
        [$service, $table] = CallerColumns::parts($place);

        return isset($this->services[$service]) && ($this->table === null || $this->table === $table);
    }

    /** @return array<int,string> service id => name of the databases this is about */
    public function services(): array
    {
        return $this->services;
    }

    public function serviceName(int $id): ?string
    {
        return $this->services[$id] ?? null;
    }

    public function serviceId(string $name): ?int
    {
        foreach ($this->services as $id => $service) {
            if (strcasecmp($service, $name) === 0) {
                return $id;
            }
        }

        return null;
    }

    /** "claims.members.ssn" */
    public function id(string $place): string
    {
        [$service, $table, $column] = CallerColumns::parts($place);

        return ($this->services[$service] ?? $service) . '.' . $table . '.' . $column;
    }

    /** @var array<int,list<string>> */
    private array $groups = [];

    /** @return non-empty-list<string> the keys that name the same record as this column, itself included, in a fixed order */
    public function linkedWith(string $place): array
    {
        [$service, $table, $column] = CallerColumns::parts($place);
        $id = $this->linked()->idOf($service, $table, $column);
        if ($id === null) {
            return [$place];
        }
        if (!isset($this->groups[$id])) {
            $places = [$place, ...array_map(static fn (object $row): string => CallerColumns::place((int)$row->service_id, (string)$row->table_name, (string)$row->column_name), $this->linked()->keysWith($id))];
            sort($places);
            $this->load($places);
            $this->groups[$id] = $places;
        }

        return $this->groups[$id];
    }

    public function linked(): LinkedColumns
    {
        return $this->linked ??= new LinkedColumns(array_keys($this->services));
    }

    /** Whether a caller can read a table, with sensitive columns or without. */
    public function mayRead(Subject $who, int $serviceId, string $table): bool
    {
        if (!isset($this->services[$serviceId])) {
            return false;
        }
        if ($who->admin || $who->isNobody()) {
            return true;
        }

        return self::mayGet($this->rows[$who->roleId] ?? [], $serviceId, $table);
    }

    /** Whether these rows of role_service_access let API calls read a table: as a list, or a record by its id. */
    public static function mayGet(array $rows, int $serviceId, string $table): bool
    {
        $path = '_table/' . $table;

        return self::reads($rows, $serviceId, $path) || self::reads($rows, $serviceId, $path . '/{id}');
    }

    /** Every table with sensitive columns: what an administrator can read. */
    public function tables(): array
    {
        return $this->tables;
    }

    public function roleName(int $roleId): ?string
    {
        return $this->roles[$roleId]['name'] ?? null;
    }

    public function roleActive(int $roleId): bool
    {
        return !empty($this->roles[$roleId]['active']);
    }

    /** @return array<int,array> places in tables() => table the role can read */
    public function ofRole(int $roleId): array
    {
        if (!isset($this->reached[$roleId])) {
            $places = [];
            if ($this->roleActive($roleId)) {
                foreach ($this->tables as $i => $table) {
                    // A record by its id is asked about on its own: a role may have one without the list.
                    if (self::mayGet($this->rows[$roleId] ?? [], $table['service_id'], $table['table'])) {
                        $places[] = $i;
                    }
                }
            }
            $this->reached[$roleId] = $places;
        }

        return array_intersect_key($this->tables, array_flip($this->reached[$roleId]));
    }

    /** Whether a role may use a service as a whole, an MCP server for one. */
    public function usesService(int $roleId, int $serviceId): bool
    {
        foreach ($this->rows[$roleId] ?? [] as $row) {
            if (((int)$row->requestor_mask & self::API_MASK) !== 0 && ((int)$row->verb_mask & self::GET_MASK) !== 0
                && ($row->service_id === null || (int)$row->service_id === $serviceId) && in_array(trim((string)$row->component, '/'), ['', '*'], true)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Whether a role's API calls may GET a component of a service: the row for exactly it, else the
     * wildcards that fit it ("*" is one), else the rows for every service.
     */
    private static function reads(array $rows, int $serviceId, string $component): bool
    {
        return (self::allows($rows, $serviceId, $component) & self::GET_MASK) !== 0;
    }
}
