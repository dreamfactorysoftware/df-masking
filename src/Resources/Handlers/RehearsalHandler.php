<?php

namespace DreamFactory\Core\Masking\Resources\Handlers;

use DreamFactory\Core\Exceptions\BadRequestException;
use DreamFactory\Core\Exceptions\NotFoundException;
use DreamFactory\Core\Masking\Baselines\RequestLog;
use DreamFactory\Core\Masking\Callers\CallerList;
use DreamFactory\Core\Masking\Callers\CallerPlan;
use DreamFactory\Core\Masking\Callers\Gets;
use DreamFactory\Core\Masking\Callers\LaterColumns;
use DreamFactory\Core\Masking\Callers\Reach;
use DreamFactory\Core\Masking\Callers\RecentCalls;
use DreamFactory\Core\Masking\Callers\Rehearsal\LimitRun;
use DreamFactory\Core\Masking\Callers\Rehearsal\Recorded;
use DreamFactory\Core\Masking\Callers\Rehearsal\Rehearsal;
use DreamFactory\Core\Masking\Callers\ScriptReads;
use DreamFactory\Core\Masking\Support\AccessRules;
use DreamFactory\Core\Masking\Support\Caller;
use DreamFactory\Core\Masking\Support\CallerColumns;
use DreamFactory\Core\Masking\Support\Catalog;
use DreamFactory\Core\Masking\Support\ColumnFormats;
use DreamFactory\Core\Masking\Support\ScanHistory;
use DreamFactory\Core\Masking\Support\Time;
use Illuminate\Support\Facades\DB;

/**
 * POST system/data_masking/rehearsal: what a planned change does to the programs that call the API
 * (Callers\Rehearsal). One body for every change, alone or together; nothing is stored:
 *
 *   callers   the body of PATCH callers: who gets masked or real values, new_keys, one column for all
 *   columns   [{service, table, column, class?, format?}]: decisions about columns, as PATCH column
 *   stop      [app id, ...]: keys that would be stopped, replaced or deleted
 *   limit     a rate limit as system/limit takes it: type, rate, period, role_id, ...
 *   role      {id, access: [...]}: all rows of role_service_access as they would be
 *
 * GET system/data_masking/rehearsal?since=&callers=: how the calls ended since the change was made.
 */
final class RehearsalHandler
{
    private const MAX_COLUMNS = 500;
    private const MAX_CALLERS = 100;

    /** @throws \DreamFactory\Core\Exceptions\RestException */
    public function rehearse(array $payload): array
    {
        if (array_intersect_key($payload, ['callers' => 1, 'columns' => 1, 'stop' => 1, 'limit' => 1, 'role' => 1]) === []) {
            throw new BadRequestException('Nothing to rehearse. Send callers, columns, stop, limit or role.');
        }
        foreach ($payload as $name => $value) {
            if (in_array($name, ['callers', 'columns', 'stop', 'limit', 'role'], true) && !is_array($value)) {
                throw new BadRequestException("Invalid $name.");
            }
        }

        return self::run($payload, isset($payload['role']) ? [$payload['role']] : []);
    }

    /**
     * The same for a draft (Drafts\Check), which can change several roles at once.
     *
     * @param array $payload `callers` as above, or nothing
     * @param list<array{id:int,access:list<array>}> $roles each as `role` above
     * @throws \DreamFactory\Core\Exceptions\RestException
     */
    public function draft(array $payload, array $roles): array
    {
        return self::run($payload, $roles);
    }

    private static function run(array $payload, array $roles): array
    {
        $until = time();
        $from = $until - RecentCalls::DAYS * 86400;
        $plan = isset($payload['callers']) ? CallersHandler::rehearsed($payload['callers']) : null;
        $before = $plan['before'] ?? AccessRules::stored();
        $after = $plan['after'] ?? $before;
        $was = $plan['reach'] ?? new Reach();
        // A role that was named and has no caller makes no calls.
        $callers = array_values(array_filter($plan['callers'] ?? CallerList::all($was), static fn (array $c): bool => in_array($c['kind'], CallerList::KINDS, true)));
        $decisions = self::decisions($payload['columns'] ?? [], $was);
        $is = $decisions === [] ? $was : $was->deciding($decisions);
        $cleared = array_keys(array_filter($decisions, static fn (array $values): bool => ($values['verdict'] ?? null) === 'clear'));
        if ($cleared !== []) {
            $after = $after->decidedNotPersonal(array_map('strval', $cleared));
        }
        $personal = array_values(array_filter(array_map('strval', array_keys($decisions)), static fn (string $place): bool => !$was->column($place)?->sensitive && $is->column($place)?->sensitive));
        $later = $personal === [] ? [] : LaterColumns::whoGets($after, $is, $personal);
        if ($later !== []) {
            $after = clone $after;
            foreach ($later as $who => $places) {
                $after->columns[$who] = array_fill_keys($places, CallerColumns::row(CallerColumns::MASKED)) + ($after->columns[$who] ?? []);
            }
        }

        $roles = array_map(self::role(...), $roles);
        $stop = self::apps($payload['stop'] ?? []);
        $moved = $plan['moved'] ?? [];
        $log = new Recorded($from, $until);
        $limit = isset($payload['limit']) ? new LimitRun($payload['limit'], $log, $from) : null;
        $rehearsal = (new Rehearsal($callers, $was, $is, new Gets($before, $was), new Gets($after, $is), $log, new ColumnHandler()))
            ->callers(array_map(static fn (array $c): string => $c['caller']['kind'] . '|' . $c['caller']['id'], $plan['changes'] ?? []), $moved)
            ->columns(array_map('strval', array_keys($decisions)))
            ->stop($stop);
        foreach ($roles as $role) {
            $rehearsal->role(...$role);
        }
        if ($limit !== null) {
            $rehearsal->limit($limit);
        }
        $newKeys = ['now' => self::newKeys($before), 'then' => self::newKeys($after)];

        return $rehearsal->run() + [
            'calls_days' => RecentCalls::DAYS,
            'calls_until' => Time::iso($until),
            'calls_since' => RequestLog::starts(),
            'new_keys' => $newKeys,
            'new_keys_columns' => $newColumns = $plan === null ? [] : CallersHandler::newKeysMoved($before, $after, $was),
            'scripts' => $newKeys['now'] !== $newKeys['then'] || $newColumns !== [] ? ScriptReads::find($was) : null,
            'limit' => $limit?->wire(),
            'stored_data_changes' => false,
            'needs_super_admin' => $plan['gives'] ?? false,
            'allowed' => (!($plan['gives'] ?? false) || Caller::current()->isSuperAdmin()) && !Caller::current()->isAi(),
            'needs_scan' => ($plan['masks'] ?? false) && !ScanHistory::firstScanDone(),
            'version' => CallersHandler::version($before),
        ];
    }

    /** @throws BadRequestException */
    public function since(?string $since, ?string $callers): array
    {
        $at = $since === null ? false : strtotime($since . (preg_match('/(?:Z|[+-]\d{2}:?\d{2})$/', $since) === 1 ? '' : ' UTC'));
        if ($at === false) {
            throw new BadRequestException('Send since, a time such as 2026-01-31T14:05:00Z.');
        }
        $names = array_values(array_unique(array_filter(array_map('trim', explode(',', (string)$callers)))));
        if ($names === [] || count($names) > self::MAX_CALLERS) {
            throw new BadRequestException('Send callers, up to ' . self::MAX_CALLERS . ' as kind|id with commas between them, as a rehearsal names them.');
        }
        $until = time();
        $at = max($at, $until - 90 * 86400);
        $all = [];
        foreach (CallerList::all(new Reach()) as $caller) {
            $all[$caller['kind'] . '|' . $caller['id']] = $caller;
        }
        $log = new Recorded($at, $until);
        $out = [];
        foreach ($names as $name) {
            [$kind, $id] = explode('|', $name, 2) + ['', ''];
            $caller = $all[$name] ?? null;
            $out[] = ['kind' => $kind, 'id' => $id, 'name' => $caller['name'] ?? null, 'known' => false]
                + ($caller === null || ($calls = $log->since($caller, $at)) === null ? [] : ['calls' => $calls]);
            $last = array_key_last($out);
            $out[$last]['known'] = isset($out[$last]['calls']);
            $out[$last] = array_diff_key($out[$last], ['calls' => 1]) + ($out[$last]['calls'] ?? ['calls' => null]);
        }

        return ['since' => Time::iso($at), 'until' => Time::iso($until), 'callers' => $out];
    }

    private static function newKeys(AccessRules $rules): string
    {
        return $rules->mode === 'on' ? CallerPlan::MASKED : CallerPlan::REAL;
    }

    /**
     * @return array<string,array<string,mixed>> place => what the dm_column row would say
     * @throws BadRequestException|NotFoundException
     */
    private static function decisions(array $columns, Reach $reach): array
    {
        if (!array_is_list($columns) || count($columns) > self::MAX_COLUMNS) {
            throw new BadRequestException('columns must be a list of up to ' . self::MAX_COLUMNS . ' {service, table, column, class, format}.');
        }
        $out = [];
        foreach ($columns as $item) {
            foreach (['service', 'table', 'column'] as $name) {
                if (!is_array($item) || !is_string($item[$name] ?? null) || $item[$name] === '') {
                    throw new BadRequestException('Each column needs service, table and column, and class or format.');
                }
            }
            $service = $reach->serviceId($item['service']) ?? throw new NotFoundException("'{$item['service']}' is not a database service Data Masking covers.");
            $place = CallerColumns::place($service, $item['table'], $item['column']);
            $out[$place] = array_intersect_key($item, ['class' => 1, 'format' => 1]);
        }
        $reach->load(array_map('strval', array_keys($out)));
        foreach ($out as $place => $item) {
            $row = $reach->column((string)$place);
            $id = $reach->id((string)$place);
            if ($row === null) {
                throw new NotFoundException("Column '$id' not found. Scan the service first.");
            }
            if ($item === []) {
                throw new BadRequestException("Send class or format for $id.");
            }
            $values = [];
            $class = array_key_exists('class', $item) ? $item['class'] : ($row->sensitive ? $row->class : null);
            if ($class !== null && !Catalog::has($class)) {
                throw new BadRequestException("Invalid class for $id.");
            }
            if (array_key_exists('class', $item)) {
                $values = ['class' => $class, 'verdict' => $class === null ? 'clear' : 'masked'];
            }
            if (array_key_exists('format', $item)) {
                if ($item['format'] !== null && ($class === null || !in_array($item['format'], ColumnFormats::allowed($class, (string)$row->column_name, $row->db_type ?? null, $row->{ColumnFormats::KEY_KIND} ?? null), true))) {
                    throw new BadRequestException("Invalid format for $id.");
                }
                $values[ColumnFormats::COLUMN] = $item['format'];
            }
            $out[$place] = $values;
        }

        return $out;
    }

    /**
     * @return list<int>
     * @throws BadRequestException
     */
    private static function apps(array $ids): array
    {
        if (!array_is_list($ids) || count($ids) > self::MAX_CALLERS || array_filter($ids, static fn ($id): bool => !is_int($id) || $id < 1) !== []) {
            throw new BadRequestException('stop must be a list of ids of API keys.');
        }

        return $ids;
    }

    /**
     * @return array{0:int,1:list<object>,2:list<object>} the role, its rows now and then
     * @throws BadRequestException|NotFoundException
     */
    private static function role(array $role): array
    {
        $id = $role['id'] ?? null;
        $access = $role['access'] ?? null;
        if (!is_int($id) || !is_array($access) || !array_is_list($access)) {
            throw new BadRequestException('role needs an id and access, all rows of role_service_access as they would be.');
        }
        if (!DB::table('role')->where('id', $id)->exists()) {
            throw new NotFoundException("There is no role with the id $id.");
        }
        $then = [];
        foreach ($access as $row) {
            if (!is_array($row) || !is_numeric($row['verb_mask'] ?? null) || !is_numeric($row['service_id'] ?? 0)) {
                throw new BadRequestException('Each row of access needs service_id, component, verb_mask and requestor_mask.');
            }
            $filters = $row['filters'] ?? null;
            $then[] = (object)[
                'service_id' => isset($row['service_id']) ? (int)$row['service_id'] : null, 'component' => (string)($row['component'] ?? ''),
                'verb_mask' => (int)$row['verb_mask'], 'requestor_mask' => (int)($row['requestor_mask'] ?? 1),
                'filters' => self::filters($filters), 'filter_op' => self::operator($filters, $row['filter_op'] ?? null),
            ];
        }
        $now = DB::table('role_service_access')->where('role_id', $id)->get()->map(static fn (object $row): object => (object)[
            'service_id' => $row->service_id, 'component' => $row->component, 'verb_mask' => $row->verb_mask, 'requestor_mask' => $row->requestor_mask,
            'filters' => self::filters($row->filters ?? null), 'filter_op' => self::operator($row->filters ?? null, $row->filter_op ?? null),
        ])->all();

        return [$id, $now, $then];
    }

    /** The record filters of a row, however they are written; null for none. */
    private static function filters(mixed $filters): ?array
    {
        $filters = is_string($filters) ? json_decode($filters, true) : $filters;

        return is_array($filters) && $filters !== [] ? $filters : null;
    }

    private static function operator(mixed $filters, mixed $operator): ?string
    {
        return self::filters($filters) === null ? null : strtoupper((string)($operator ?: 'AND'));
    }
}
