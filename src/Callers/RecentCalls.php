<?php

namespace DreamFactory\Core\Masking\Callers;

use DreamFactory\Core\Masking\Baselines\RequestLog;
use DreamFactory\Core\Masking\Support\Catalog;
use DreamFactory\Core\Masking\Support\ColumnFormats;
use DreamFactory\Core\Masking\Support\Time;
use Illuminate\Database\Query\Builder;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Schema;

/**
 * What one caller did with single columns lately, by the request log: read, filtered, sorted, looked
 * up by. Only answered calls count, and none of the admin interface; what a read is, the log itself
 * says (RequestLog::reads()). The log keeps the shape of a call ("filter=
 * member_id = ?; order=paid_at desc"), never a value.
 *
 * null for callers the log does not tell apart: AI signed in as an administrator, and AI clients
 * of an MCP server.
 */
final class RecentCalls
{
    public const DAYS = 30;

    /** Most different calls looked at, the most frequent first. */
    private const MOST = 5000;

    /** Comparisons that keep working on a masked column, up to 25 values (Enforcement\Filter\FilterRewriter). */
    public const EXACT = ['=', '!=', '<>', 'eq', 'ne', 'in', 'not in'];

    /** @var array<string,list<object>>|null "service|table", lower case => calls */
    private ?array $calls = null;

    /** @var list<object>|null calls whose answers held personal data, by the names they noted; null: not noted here */
    private ?array $answers = null;

    /** @var array<string,array<int,object>> "service|table", lower case => those of $answers that can hold a column of it */
    private array $answersOf = [];

    /** @var array<string,int|bool> how system/request_log finds the calls of this caller */
    private array $who = [];

    private readonly int $from;
    private readonly int $until;

    /**
     * @param array $caller of CallerList::all()
     * @param int|null $until the time of the question, the same for all callers of one answer
     */
    public function __construct(array $caller, ?int $until = null)
    {
        $this->until = $until ?? time();
        $this->from = max($this->until - self::DAYS * 86400, GivenAgain::since($caller));
        $this->who = self::who($caller);
        if ($this->who === [] || !RequestLog::recording()) {
            return;
        }
        try {
            if (!Schema::hasTable(RequestLog::TABLE)) {
                return;
            }
            $reads = RequestLog::reads();
            $byId = "CASE WHEN resource LIKE '!_table/%/%' ESCAPE '!' THEN 1 ELSE 0 END";
            $noted = $reads === null ? '0' : 'CASE WHEN personal IS NULL THEN 0 ELSE 1 END';
            $rows = $this->mine($reads)
                ->whereNotNull('table_name')->where('resource', 'like', '_table/%')
                ->groupBy('service_name', 'table_name', 'verb', 'query_shape', DB::raw($byId))
                ->when($reads !== null, static fn ($q) => $q->groupByRaw($noted))
                ->orderByDesc('n')->limit(self::MOST)
                ->get(['service_name', 'table_name', 'verb', 'query_shape', DB::raw("$byId as by_id"), DB::raw("$noted as noted"), DB::raw('COUNT(*) as n'), DB::raw('MAX(occurred_at) as last_at')]);
            $answers = $reads === null ? null : $reads::ofKind($this->mine($reads), $reads::ANY)
                ->groupBy('service_name', 'table_name', 'masked_fields', 'real_fields')
                ->get(['service_name', 'table_name', 'masked_fields', 'real_fields', DB::raw('COUNT(*) as n'), DB::raw('MAX(occurred_at) as last_at')])->all();
            $this->calls = [];
            foreach ($rows as $row) {
                $this->calls[strtolower($row->service_name . '|' . $row->table_name)][] = $row;
            }
            $this->answers = $answers;
        } catch (\Throwable $e) {
            Log::warning('df-masking: recent calls could not be read from the request log: ' . $e->getMessage());
            $this->calls = null;
        }
    }

    /**
     * How system/request_log finds the calls of a caller; [] when the log does not tell them apart.
     *
     * @return array<string,int|bool>
     */
    public static function who(array $caller): array
    {
        return match (true) {
            // An administrator who sends a key as well gets what administrators get.
            $caller['app_id'] !== null => ['app_id' => $caller['app_id'], 'admins' => false],
            $caller['user_id'] !== null => ['user_id' => $caller['user_id']],
            $caller['kind'] === CallerList::ADMINS => ['admins' => true],
            default => [],
        };
    }

    /** The answered calls of this caller, without those of the admin interface. */
    private function mine(?string $reads): Builder
    {
        $query = DB::table(RequestLog::TABLE)->where('occurred_at', '>=', Time::fromTs($this->from))->where('occurred_at', '<=', Time::fromTs($this->until));
        $reads === null
            ? $query->where('status_code', '<', 400)->when(Schema::hasColumn(RequestLog::TABLE, 'console'), static fn ($q) => $q->where('console', false))
            : $reads::counted($query);

        return self::only($query, $this->who);
    }

    /** @param array<string,int|bool> $who of who() */
    public static function only(Builder $query, array $who, ?array $admins = null): Builder
    {
        foreach (['app_id', 'user_id'] as $name) {
            if (isset($who[$name])) {
                $query->where($name, $who[$name]);
            }
        }
        if (isset($who['admins'])) {
            $admins ??= DB::table('user')->where('is_sys_admin', true)->pluck('id')->all();
            $who['admins']
                ? $query->whereIn('user_id', $admins)
                : $query->where(static fn (Builder $q) => $q->whereNull('user_id')->orWhereNotIn('user_id', $admins));
        }

        return $query;
    }

    public function known(): bool
    {
        return $this->calls !== null;
    }

    /**
     * `read`: answers that held the column, as the log noted them (`read_real`, `read_masked`: how; one
     * answer can hold both, as related records), the last one at `last_read_at`; `not_known`: calls to the
     * table where that was not noted. `filter` and `not_known_filter`: the parameters with which
     * system/request_log lists exactly these calls. Where the log does not note answers, `read` goes by
     * what the calls asked for and the others are null.
     *
     * `filtered_by_value`: filters that compare it with a value (all but IS NULL); `filtered_loosely`: with
     * anything but = and IN; `unclear`: calls with a filter or a list of fields the log could not keep as a
     * whole. These go by what was asked for: whether an answer held the column does not matter.
     *
     * @return array{read:int,filtered:int,filtered_by_value:int,filtered_loosely:int,sorted:int,grouped:int,by_id:int,unclear:int,
     *               last_at:?string,read_real:?int,read_masked:?int,not_known:?int,last_read_at:?string,filter:?array,not_known_filter:?array}|null
     */
    public function of(string $service, object $column): ?array
    {
        if ($this->calls === null) {
            return null;
        }
        $out = ['read' => 0, 'filtered' => 0, 'filtered_by_value' => 0, 'filtered_loosely' => 0, 'sorted' => 0, 'grouped' => 0, 'by_id' => 0, 'unclear' => 0];
        $last = null;
        $held = $this->held($service, $column);
        $name = mb_strtolower((string)$column->column_name);
        $isId = ($column->{ColumnFormats::KEY_KIND} ?? null) === 'primary';
        foreach ($this->calls[strtolower($service . '|' . $column->table_name)] ?? [] as $row) {
            $parts = [];
            foreach (explode('; ', mb_strtolower((string)$row->query_shape)) as $part) {
                [$option, $value] = explode('=', $part, 2) + ['', ''];
                $parts[$option] = $value;
            }
            $uses = [];
            $fields = isset($parts['fields']) ? array_map(self::bare(...), explode(',', $parts['fields'])) : ['*'];
            if ($row->verb === 'GET' && $held !== null && !$row->noted) {
                $held['not_known'] += (int)$row->n;
            }
            if ($held === null && $row->verb === 'GET' && ($parts['count_only'] ?? '') !== 'true' && (in_array('*', $fields, true) || in_array($name, $fields, true))) {
                $uses['read'] = true;
            }
            $operators = self::operators($parts['filter'] ?? '', $name);
            if ($operators !== []) {
                $uses['filtered'] = true;
            }
            if (array_diff($operators, ['is null', 'is not null']) !== []) {
                $uses['filtered_by_value'] = true;
            }
            if (array_diff($operators, self::EXACT, ['is null', 'is not null']) !== []) {
                $uses['filtered_loosely'] = true;
            }
            foreach (['order' => 'sorted', 'group' => 'grouped'] as $option => $use) {
                $names = array_map(static fn (string $t): string => self::bare(preg_replace('/\s+(?:asc|desc)$/', '', trim($t)) ?? ''), explode(',', $parts[$option] ?? ''));
                if (in_array($name, $names, true)) {
                    $uses[$use] = true;
                }
            }
            if ((isset($parts['id_field']) ? self::bare($parts['id_field']) === $name : $isId) && ((int)$row->by_id === 1 || (isset($parts['records']) && $row->verb === 'GET'))) {
                $uses['by_id'] = true;
            }
            if (($parts['filter'] ?? '') === '?' || (!isset($uses['read']) && !$row->noted && in_array('?', $fields, true))) {
                $uses['unclear'] = true;
            }
            foreach (array_keys($uses) as $use) {
                $out[$use] += (int)$row->n;
            }
            if ($uses !== []) {
                $last = max($last ?? 0, Time::ts($row->last_at));
            }
        }
        if ($held !== null) {
            $out['read'] = $held['read'];
            $last = max($last ?? 0, $held['last'] ?? 0) ?: null;
        }
        $filter = $held === null ? null : RequestLog::filter($this->from, $this->until, ['service' => $service, 'table' => (string)$column->table_name, 'column' => (string)$column->column_name] + $this->who);

        return $out + [
            'last_at' => $last === null ? null : Time::iso($last),
            'read_real' => $held['real'] ?? null,
            'read_masked' => $held['masked'] ?? null,
            'not_known' => $held['not_known'] ?? null,
            'last_read_at' => isset($held['last']) ? Time::iso($held['last']) : null,
            'filter' => $filter,
            'not_known_filter' => $filter === null ? null : ['personal' => 'not_known'] + $filter,
        ];
    }

    /** @return array{read:int,real:int,masked:int,not_known:int,last:?int}|null null where answers are not noted */
    private function held(string $service, object $column): ?array
    {
        if ($this->answers === null) {
            return null;
        }
        $reads = RequestLog::reads();
        $table = mb_strtolower((string)$column->table_name);
        // Answers of the table itself, or with related records of it.
        $answers = $this->answersOf[strtolower($service) . '|' . $table] ??= array_filter(
            $this->answers,
            static fn (object $row): bool => strcasecmp((string)$row->service_name, $service) === 0
                && (mb_strtolower((string)$row->table_name) === $table
                    || str_contains(mb_strtolower($row->masked_fields . ' ' . $row->real_fields), mb_strtolower(substr((string)json_encode($table, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES), 1, -1)) . '_by_'))
        );
        $out = ['read' => 0, 'real' => 0, 'masked' => 0, 'not_known' => 0, 'last' => null];
        foreach ($answers as $row) {
            $held = $reads::held($row, (string)$column->table_name, (string)$column->column_name);
            $n = (int)$row->n;
            $out['real'] += $held['real'] ? $n : 0;
            $out['masked'] += $held['masked'] ? $n : 0;
            $out['not_known'] += $held['unsure'] ? $n : 0;
            if ($held['real'] || $held['masked']) {
                $out['read'] += $n;
                $out['last'] = max($out['last'] ?? 0, (int)Time::ts($row->last_at));
            }
        }

        return $out;
    }

    /**
     * What no longer works as before once the caller gets the column masked, in words: what it did
     * lately, or everything that would, where its calls are not known (`calls` null).
     *
     * @return list<array{code:string,calls:?int,text:string}>
     */
    public static function stops(string $column, ?string $tier, ?array $calls): array
    {
        $exact = in_array($tier, [Catalog::TIER_IDENTITY, Catalog::TIER_QUASI], true);
        $found = $exact ? [
            'filter_loosely' => [$calls['filtered_loosely'] ?? null, "Filters on $column with LIKE, less than or greater than find nothing. = and IN go on working with real values, up to 25 at once."],
        ] : [
            'filter' => [$calls['filtered_by_value'] ?? null, "Filters on $column find nothing; only IS NULL and IS NOT NULL go on working."],
            'by_id' => [$calls['by_id'] ?? null, "Looking up records by $column finds nothing."],
        ];
        $found += [
            'sort' => [$calls['sorted'] ?? null, "Sorting by $column is left out: records come in the order of the database."],
            'group' => [$calls['grouped'] ?? null, "Grouping by $column is left out."],
        ];
        $out = [];
        foreach ($found as $code => [$n, $text]) {
            if ($calls === null || $n > 0) {
                $out[] = ['code' => $code, 'calls' => $calls === null ? null : $n, 'text' => $text];
            }
        }

        return $out;
    }

    /** What a masked value is in place of the stored one, in words. */
    public static function masked(string $column, string $format, bool $chosen = false): string
    {
        return match ($format) {
            'number' => "$column is a stand-in number, not the stored one. The same record has the same stand-in in every table.",
            'token' => "$column is a stand-in, the same one for the same value.",
            'year', 'year_iso' => "$column has the year only, no full date.",
            'year_month' => "$column has the year and the month only, no full date.",
            'last4' => "$column has the last 4 characters only.",
            'initial' => "$column has the first letter only.",
            'null' => "$column is empty.",
            'held' => $chosen ? "$column is *** in every record." : "$column is *** until somebody decides about it.",
            'span' => "Numbers and email addresses found in $column are masked, the rest of the text stays, names too.",
            default => "$column is dots only.",
        };
    }

    /** "members.ssn" => "ssn" */
    public static function bare(string $name): string
    {
        $name = trim($name);
        $dot = strrpos($name, '.');

        return $dot === false ? $name : substr($name, $dot + 1);
    }

    /** @return list<string> how a filter compares the column: "=", "in", "like", ... */
    public static function operators(string $filter, string $name): array
    {
        $pattern = '/(?<![\p{L}\p{N}_$-])(?:[\p{L}\p{N}_$-]+\.)*' . preg_quote($name, '/')
            . '\s+(>=|<=|!=|<>|=|>|<|is not null|is null|(?:not )?(?:in|like|contains|starts with|ends with|between)|gte|lte|ne|eq|gt|lt|all)(?![\p{L}\p{N}_])/u';

        return $filter !== '' && preg_match_all($pattern, $filter, $m) > 0 ? array_values(array_unique($m[1])) : [];
    }
}
