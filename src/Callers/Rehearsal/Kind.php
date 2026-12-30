<?php

namespace DreamFactory\Core\Masking\Callers\Rehearsal;

use DreamFactory\Core\Masking\Callers\RecentCalls;
use DreamFactory\Core\Masking\Support\Catalog;
use DreamFactory\Core\Masking\Support\ColumnFormats;

/**
 * One kind of call: the same method on the same table or part of an API, with the same fields,
 * filter, sorting and grouping. Page and page size make no difference, nor do the values, which the
 * request log does not have.
 */
final class Kind
{
    /** What a masked value does to a call. */
    public const VALUE = 'value';
    public const FILTER = 'filter';
    public const BY_ID = 'by_id';
    public const SORT = 'sort';
    public const GROUP = 'group';
    public const AGGREGATE = 'aggregate';
    /** A write that finds its records by the column is refused. */
    public const WRITE = 'write_refused';

    /** Related records that are found by it stay out. */
    public const JOIN = 'join';

    /** Why it is not known. */
    public const NOT_RECORDED = 'not_recorded';
    public const INCOMPLETE = 'shape_incomplete';
    public const LONG_LIST = 'list_over_25';
    public const RELATED = 'related';
    public const ROUTINE = 'routine';
    public const DESCRIPTION = 'description';
    public const SCRIPT = 'script';
    public const INSERT = 'insert_values';

    /** Stands for what the log left out. */
    private const GAP = "\u{2026}";

    private const TABLE = '_table';

    public int $calls = 0;
    public ?int $last = null;

    /** @var array<string,string> option => what the log kept of it, lower case */
    private readonly array $parts;

    private readonly bool $cut;

    /** @var list<string>|null|false false: not looked at yet */
    private array|null|false $related = false;

    /**
     * @param string $part the part of the API: "_table", "_schema", "_proc", ... or "" for any other path
     * @param bool $recorded false: from before the log kept what calls ask for
     */
    public function __construct(
        public readonly string $service,
        public readonly string $part,
        public readonly ?string $table,
        public readonly string $verb,
        public readonly bool $byId,
        public readonly bool $recorded,
        public readonly ?string $shape,
    ) {
        $parts = [];
        foreach (explode('; ', mb_strtolower((string)$shape)) as $one) {
            [$option, $value] = explode('=', $one, 2) + ['', ''];
            if ($option !== '') {
                $parts[$option] = $value;
            }
        }
        $this->parts = $parts;
        $this->cut = str_ends_with((string)$shape, self::GAP);
    }

    /** Without what makes no other kind: the page, and how many records. */
    public static function shape(?string $shape): ?string
    {
        $kept = array_filter(explode('; ', (string)$shape), static fn (string $one): bool => $one !== '' && preg_match('/^(?:limit|offset)=/', $one) !== 1);
        $kept = array_map(static fn (string $one): string => preg_replace('/^records=\d+$/', 'records=?', $one) ?? $one, $kept);

        return $kept === [] ? null : implode('; ', $kept);
    }

    public function isTable(): bool
    {
        return $this->part === self::TABLE && $this->table !== null;
    }

    public function reads(): bool
    {
        return $this->verb === 'GET';
    }

    /** As the access rules of a role name it. */
    public function component(): string
    {
        return $this->table === null ? $this->part : $this->part . '/' . $this->table;
    }

    /**
     * Tables of related records it asks for, lower case; null when that is not known ("related=*").
     *
     * @return list<string>|null
     */
    public function related(): ?array
    {
        return $this->related === false ? $this->related = $this->relatedTables() : $this->related;
    }

    private function relatedTables(): ?array
    {
        if (!isset($this->parts['related'])) {
            return $this->cut ? null : [];
        }
        $out = [];
        foreach (explode(',', $this->parts['related']) as $name) {
            $name = trim($name);
            $at = strpos($name, '_by_');
            if ($at === false || $at === 0) {
                return null;
            }
            $dot = strrpos(substr($name, 0, $at), '.');
            $out[] = substr($name, $dot === false ? 0 : $dot + 1, $at - ($dot === false ? 0 : $dot + 1));
        }

        return $out;
    }

    /**
     * What this kind of call does with a column of related records it asks for.
     *
     * @return array{does:list<string>,unknown:list<string>}
     */
    public function usesRelated(string $table, string $column): array
    {
        $does = $unknown = [];
        $related = $this->related();
        if ($related === null) {
            return ['does' => [], 'unknown' => [self::RELATED]];
        }
        if (!in_array($table, $related, true) || $this->countOnly()) {
            return ['does' => [], 'unknown' => []];
        }
        foreach (array_map(trim(...), explode(',', $this->parts['related'])) as $i => $name) {
            if ($related[$i] !== $table) {
                continue;
            }
            foreach (['fields' => self::VALUE, 'order' => self::SORT, 'group' => self::GROUP] as $option => $code) {
                $names = $this->parts["$name.$option"] ?? ($option === 'fields' ? '*' : '');
                $names = array_map(static fn (string $t): string => RecentCalls::bare(preg_replace('/\s+(?:asc|desc)$/', '', trim($t)) ?? ''), explode(',', $names));
                if (in_array($column, $names, true) || in_array('*', $names, true)) {
                    $does[] = $code;
                } elseif (array_intersect(['?', self::GAP], $names) !== []) {
                    $unknown[] = self::INCOMPLETE;
                }
            }
        }
        if ($this->cut) {
            $unknown[] = self::INCOMPLETE;
        }

        return ['does' => array_values(array_unique($does)), 'unknown' => array_values(array_unique($unknown))];
    }

    /** Whether it asks for related records that are found by a column of its own table or of theirs: claims_by_member_id. */
    public function joinsOn(string $table, string $column): bool
    {
        if ($this->countOnly()) {
            return false;
        }
        foreach ($this->related() ?? [] as $i => $other) {
            $name = trim(explode(',', $this->parts['related'])[$i]);
            if (substr($name, strpos($name, '_by_') + 4) === $column && in_array($table, [$other, mb_strtolower((string)$this->table)], true)) {
                return true;
            }
        }

        return false;
    }

    /** Whether it finds no record while this column comes masked: looked up by its id, or nothing else could match its filter. */
    public function findsNone(object $column, string $tier): bool
    {
        if (!$this->reads() || !$this->recorded || $this->cut) {
            return false;
        }
        $does = $this->uses($column, $tier)['does'];
        $filter = $this->parts['filter'] ?? '';

        return in_array(self::BY_ID, $does, true)
            || (in_array(self::FILTER, $does, true) && RecentCalls::operators($filter, mb_strtolower((string)$column->column_name)) !== []
                && preg_match('/\bor\b|\|\||\bnot\s*\(|\bnot\s+(?!in\b|like\b|null\b)/', $filter) !== 1);
    }

    /** The column that related records of a table are found by; null when it asks for them in more than one way, or not. */
    public function relatedBy(string $table): ?string
    {
        $at = array_keys($this->related() ?? [], $table, true);
        $name = count($at) === 1 ? trim(explode(',', $this->parts['related'])[$at[0]]) : '.';

        return str_contains($name, '.') ? null : substr($name, strpos($name, '_by_') + 4);
    }

    /** Answered with a number and no record. */
    private function countOnly(): bool
    {
        return ($this->parts['count_only'] ?? '') === 'true';
    }

    /**
     * What this kind of call does with a column of its table that comes masked: one of the codes above
     * for each, and why something is not known.
     *
     * @param object $column a dm_column row
     * @return array{does:list<string>,unknown:list<string>}
     */
    public function uses(object $column, string $tier): array
    {
        if (!$this->recorded) {
            return ['does' => [], 'unknown' => [self::NOT_RECORDED]];
        }
        $name = mb_strtolower((string)$column->column_name);
        $isId = ($column->{ColumnFormats::KEY_KIND} ?? null) === 'primary';
        $exact = in_array($tier, [Catalog::TIER_IDENTITY, Catalog::TIER_QUASI], true);
        $does = $unknown = [];

        $fields = isset($this->parts['fields']) ? array_map(trim(...), explode(',', $this->parts['fields'])) : null;
        foreach ($fields ?? [] as $field) {
            if (preg_match('/^(sum|avg|min|max)\((?:distinct )?(.+)\)$/', $field, $m) === 1 && RecentCalls::bare($m[2]) === $name) {
                $does[] = self::AGGREGATE;
            }
        }
        $all = $fields === null ? $this->reads() || $isId : in_array('*', $fields, true);
        // The column that related records are found by comes along, asked for or not.
        $all = $all || $this->joinsOn(mb_strtolower((string)$this->table), $name);
        if ($this->countOnly()) {
            $does = [];
        } elseif ($all || in_array($name, array_map(RecentCalls::bare(...), $fields ?? []), true)) {
            $does[] = self::VALUE;
        } elseif (array_intersect(['?', self::GAP], $fields ?? []) !== []) {
            $unknown[] = self::INCOMPLETE;
        }

        foreach (['filter', 'having'] as $option) {
            $filter = $this->parts[$option] ?? '';
            if ($filter === '?' || ($filter !== '' && str_contains($filter, self::GAP))) {
                $unknown[] = self::INCOMPLETE;
            }
            $compared = array_diff(RecentCalls::operators($filter, $name), ['is null', 'is not null']);
            if ($compared !== [] && (!$exact || array_diff($compared, RecentCalls::EXACT) !== [])) {
                $does[] = $this->reads() ? self::FILTER : self::WRITE;
            } elseif (array_intersect($compared, ['in', 'not in']) !== []) {
                $unknown[] = self::LONG_LIST;
            }
        }
        foreach (['order' => self::SORT, 'group' => self::GROUP] as $option => $code) {
            $names = array_map(static fn (string $t): string => RecentCalls::bare(preg_replace('/\s+(?:asc|desc)$/', '', trim($t)) ?? ''), explode(',', $this->parts[$option] ?? ''));
            if (in_array($name, $names, true)) {
                $does[] = $code;
            } elseif (array_intersect(['?', self::GAP], $names) !== []) {
                $unknown[] = self::INCOMPLETE;
            }
        }
        $idField = $this->parts['id_field'] ?? null;
        $looksUp = $this->byId || (isset($this->parts['records']) && $this->verb !== 'POST' && !isset($this->parts['filter']));
        if ($looksUp && ($idField === null ? $isId : in_array($name, array_map(RecentCalls::bare(...), explode(',', $idField)), true)) && !$exact) {
            $does[] = $this->reads() ? self::BY_ID : self::WRITE;
        }
        if ($this->cut) {
            $unknown[] = self::INCOMPLETE;
        }

        return ['does' => array_values(array_unique($does)), 'unknown' => array_values(array_unique($unknown))];
    }

    public function wire(): array
    {
        return [
            'service' => $this->service, 'part' => $this->part === '' ? null : $this->part, 'table' => $this->table, 'verb' => $this->verb,
            'by_id' => $this->byId, 'shape' => $this->shape, 'calls' => $this->calls,
        ];
    }
}
