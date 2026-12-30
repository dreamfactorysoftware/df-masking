<?php

namespace DreamFactory\Core\Masking\Resources\Handlers;

use DreamFactory\Core\Exceptions\BadRequestException;
use DreamFactory\Core\Exceptions\ConflictResourceException;
use DreamFactory\Core\Exceptions\NotFoundException;
use DreamFactory\Core\Masking\Callers\CallerList;
use DreamFactory\Core\Masking\Callers\LaterColumns;
use DreamFactory\Core\Masking\Callers\Reach;
use DreamFactory\Core\Masking\Scanner\Rules;
use DreamFactory\Core\Masking\Scanner\ScanVerdict;
use DreamFactory\Core\Masking\Support\AccessRules;
use DreamFactory\Core\Masking\Support\Actions;
use DreamFactory\Core\Masking\Support\Activity;
use DreamFactory\Core\Masking\Support\Caller;
use DreamFactory\Core\Masking\Support\CallerColumns;
use DreamFactory\Core\Masking\Support\Catalog;
use DreamFactory\Core\Masking\Support\ColumnFormats;
use DreamFactory\Core\Masking\Support\Origin;
use DreamFactory\Core\Masking\Support\PolicyVersion;
use DreamFactory\Core\Masking\Support\Retry;
use DreamFactory\Core\Masking\Support\RoleEnforcement;
use DreamFactory\Core\Masking\Support\Sentences;
use DreamFactory\Core\Masking\Support\Tables;
use DreamFactory\Core\Masking\Support\Time;
use DreamFactory\Core\Masking\Support\Undo;
use Illuminate\Support\Facades\DB;

/**
 * POST system/data_masking/activity/{id}/undo: takes back the change an entry tells of.
 *
 * Only as long as everything it touched is as it left it: otherwise 409, with context.reason. All
 * entries of the same request belong to one change and are taken back together. It needs the same right
 * as making the change by hand: who gives somebody real values has to be the super admin. Taking a
 * change back is a change like any other, with entries of its own, and can be taken back too.
 *
 * With `whole`, everything the same action changed goes back at once (Support\Actions): the changes of all requests
 * that came with the same change_id. What was taken back before stays as it is.
 *
 * Covers who gets masked values (callers, access, the mode) and decisions about columns and their
 * formats. Rules, formats of whole classes, scans, baselines, and real values given to single
 * administrators for a time have their own ways.
 */
final class UndoHandler
{
    /** Not a change of a kind this covers, made before it was kept, or too large to keep. */
    public const NOT_KEPT = 'not_kept';
    /** Something it touched was changed since. */
    public const CHANGED_SINCE = 'changed_since';
    /** Something it touched is not there any more. */
    public const GONE = 'gone';
    /** It was taken back already. */
    public const TAKEN_BACK = 'taken_back';

    private const MESSAGES = [
        self::NOT_KEPT => 'This entry cannot be taken back.',
        self::CHANGED_SINCE => 'This cannot be taken back: something it set was changed since.',
        self::GONE => 'This cannot be taken back: a role or a column it concerns no longer exists.',
        self::TAKEN_BACK => 'This was taken back already.',
    ];

    /** Entries of one change are written together: as far from each other as this at most. */
    private const NEAR = 500;

    /** Why it is taken back. */
    private ?string $why = null;
    private ?AccessRules $rules = null;
    private ?Reach $reach = null;
    /** @var list<array>|null */
    private ?array $callers = null;
    /** @var array<string,bool> by what goes back */
    private array $gives = [];
    /** The first entry $later speaks of. */
    private ?int $since = null;
    /** Kinds of entries that change something; the others only tell what happened. */
    private const CHANGES = ['mode', 'decision', 'access', 'rule', 'baseline'];

    /** @var array<string,array{id:int,undoes:list<string>,live:bool}> changes from $since on, by name */
    private array $later = [];
    /** @var array<string,list<string>> the same by what they set */
    private array $setBy = [];

    /**
     * @return array{undone:true,entries:list<int>,written:list<int>} the entries taken back, and those that tell of it
     * @throws BadRequestException|NotFoundException|ConflictResourceException|\DreamFactory\Core\Exceptions\ForbiddenException
     */
    public function undo(string $id, bool $whole = false, ?string $why = null): array
    {
        $this->why = $why;
        if (filter_var($id, FILTER_VALIDATE_INT) === false || (int)$id < 1) {
            throw new BadRequestException('Send the id of an activity entry.');
        }
        $id = (int)$id;
        Guard::requireSysAdmin('Blocked an attempt to take back a change', 'Only a system administrator can take back a change.');
        $entry = DB::table(Tables::ACTIVITY)->where('id', $id)->first(['id', 'meta', 'text', 'target'])
            ?? throw new NotFoundException("There is no activity entry $id.");
        if ($whole) {
            return AccessHandler::locked(function () use ($id): array {
                [$changes, $what, $entries, $reason] = $this->together(Actions::with([$id])[$id] ?? []);
                if ($reason !== null) {
                    throw self::conflict($reason);
                }

                return $this->takeBack($id, $what, $entries, array_values($changes));
            });
        }
        $change = self::noted($entry)['change'] ?? throw self::conflict(self::NOT_KEPT);

        return AccessHandler::locked(function () use ($id, $change): array {
            $entries = self::ofChange($id, $change);
            $what = $this->what($entries);
            $reason = $this->reason($what, $entries);
            if ($reason !== null) {
                throw self::conflict($reason);
            }

            return $this->takeBack($id, $what, $entries);
        });
    }

    /** @param list<int> $changes one entry of each change, when it is more than the one of $id */
    private function takeBack(int $id, array $what, array $entries, array $changes = []): array
    {
        if (isset($what['rules'])) {
            // Before anything is written: all of it goes back, or nothing.
            CallersHandler::mayRestore($what['rules']['back']);
        }
        $last = (int)DB::table(Tables::ACTIVITY)->max('id');
        Undo::taking($changes[0] ?? $id, function () use ($what, $entries): void {
            if (isset($what['columns'])) {
                $this->decisionsBack($what['columns'], $entries);
            }
            if (isset($what['rules'])) {
                (new CallersHandler())->restore($what['rules']['back'], isset($what['columns']));
            }
        }, array_slice($changes, 1), $this->why);

        return [
            'undone' => true,
            'entries' => array_map(static fn (object $e): int => (int)$e->id, $entries),
            'written' => array_map('intval', DB::table(Tables::ACTIVITY)->where('id', '>', $last)->where('meta', 'like', '%"undoes":' . ($changes[0] ?? $id) . '%')->orderBy('id')->pluck('id')->all()),
        ];
    }

    /**
     * The same as possible(), for everything the actions of these entries changed.
     *
     * @param array<int,list<int>> $groups ids of entries, each a part of one action
     * @return array<int,array{possible:bool,reason:?string,columns:int,needs_super_admin:bool,undone:?array{id:int,at:string,actor:string,actor_id:?int,note:?string}}>
     *         by the same keys; `undone`: which entry took back the last of it, when nothing of it stands any more
     */
    public function possibleTogether(array $groups): array
    {
        $ids = array_values(array_unique(array_merge([], ...array_values($groups))));
        if ($ids === []) {
            return [];
        }
        $actions = Actions::with($ids);
        $this->later(min($ids) - self::NEAR);
        $out = [];
        foreach ($groups as $key => $of) {
            $rows = [];
            foreach ($of as $id) {
                foreach ($actions[$id] ?? [] as $row) {
                    $rows[(int)$row->id] = $row;
                }
            }
            ksort($rows);
            [, $what, , $reason, $undone] = $this->together(array_values($rows));
            $out[$key] = [
                'possible' => $reason === null, 'reason' => $reason,
                'columns' => count(array_merge([], ...array_column($what['columns'] ?? [], 'ids'))),
                'needs_super_admin' => $reason === null && isset($what['rules']) && $this->gives($what['rules']['back']),
                'undone' => $undone,
            ];
        }

        return $out;
    }

    /**
     * What an action changed in all, without what was taken back already.
     *
     * @param list<object> $rows its entries, oldest first
     * @return array{0:array<string,int>,1:array,2:list<object>,3:?string,4:?array} the first entry of each change by its
     *         name, as it was and as it is now, the entries, why it cannot be taken back, and what took all of it back
     */
    private function together(array $rows): array
    {
        $by = $entries = [];
        $kept = true;
        foreach ($rows as $row) {
            $noted = self::noted($row);
            if (isset($noted['change'])) {
                $by[$noted['change']][] = $row;
            } elseif (in_array($row->kind, self::CHANGES, true)) {
                $kept = false;
            }
        }
        if ($by === [] || !$kept) {
            return [[], [], [], self::NOT_KEPT, null];
        }
        $this->later((int)$rows[0]->id);
        $changes = $whats = [];
        $last = null;
        foreach ($by as $change => $of) {
            if ($this->isTakenBack((string)$change)) {
                $last = max($last, $this->later[$change]['by'] ?? null);
                continue;
            }
            $changes[(string)$change] = (int)$of[0]->id;
            $whats[] = $this->what($of);
            array_push($entries, ...$of);
        }
        if ($changes === []) {
            return [[], [], [], self::TAKEN_BACK, self::who($last)];
        }
        if (in_array([], $whats, true)) {
            return [$changes, [], $entries, self::NOT_KEPT, null];
        }
        $what = self::merged($whats);
        $reason = $this->broken($what);
        foreach ($reason === null ? $changes : [] as $change => $id) {
            $reason ??= $this->hasNewer($change, $what, $changes) ? self::CHANGED_SINCE : null;
        }

        return [$changes, $what, $entries, $reason, null];
    }

    /** @return array{id:int,at:string,actor:string,actor_id:?int,note:?string}|null */
    private static function who(?int $id): ?array
    {
        $row = $id === null ? null : DB::table(Tables::ACTIVITY)->where('id', $id)->first(['id', 'created_at', 'actor', 'actor_id', 'meta']);

        return $row === null ? null : [
            'id' => (int)$row->id, 'at' => Time::iso($row->created_at), 'actor' => (string)$row->actor,
            'actor_id' => $row->actor_id === null ? null : (int)$row->actor_id,
            'note' => json_decode((string)$row->meta, true)[Undo::WHY] ?? null,
        ];
    }

    /**
     * Several changes as one: how things were before the first and after the last of them.
     *
     * @param non-empty-list<array> $whats oldest first
     */
    private static function merged(array $whats): array
    {
        if (count($whats) === 1) {
            return $whats[0];
        }
        $rules = ['back' => [], 'then' => []];
        $columns = [];
        foreach ($whats as $what) {
            foreach ($rules as $side => $so) {
                foreach ($what['rules'][$side] ?? [] as $name => $value) {
                    $values = match ($name) {
                        'roles' => array_column($value, null, 'role_id'),
                        'columns' => array_combine(array_map(self::place(...), $value), $value),
                        default => null,
                    };
                    if ($values !== null) {
                        $had = $so[$name] ?? [];
                        $rules[$side][$name] = $side === 'back' ? $had + $values : array_replace($had, $values);
                    } elseif ($side === 'then' || !array_key_exists($name, $so)) {
                        $rules[$side][$name] = $value;
                    }
                }
            }
            foreach ($what['columns'] ?? [] as $group) {
                foreach ($group['ids'] as $id) {
                    $columns[$id] = ['back' => $columns[$id]['back'] ?? $group['back'], 'then' => $group['then']];
                }
            }
        }
        foreach ($rules as $side => $so) {
            foreach (['roles', 'columns'] as $name) {
                if (isset($so[$name])) {
                    $rules[$side][$name] = array_values($so[$name]);
                }
            }
        }
        $groups = [];
        foreach ($columns as $id => $one) {
            $key = json_encode($one);
            $groups[$key] ??= $one + ['ids' => []];
            $groups[$key]['ids'][] = $id;
        }

        return ($rules['back'] === [] ? [] : ['rules' => $rules]) + ($groups === [] ? [] : ['columns' => array_values($groups)]);
    }

    private static function placeOf(array $row): string
    {
        return CallerColumns::place($row['service_id'], $row['table'], $row['column']);
    }

    private static function place(array $row): string
    {
        return json_encode([$row['who'], $row['service_id'], $row['table'], $row['column']]);
    }

    /**
     * Whether entries can be taken back now, for a page of them. Nothing here says who may.
     *
     * @param list<object> $rows id and meta
     * @return array<int,array{possible:bool,reason:?string,with:list<int>,columns:int,needs_super_admin:bool}> by id, of the entries that are changes;
     *                    `with`: the other entries that go back together with it; `columns`: the decisions about columns that do
     */
    public function possible(array $rows): array
    {
        $changes = [];
        foreach ($rows as $row) {
            $change = self::noted($row)['change'] ?? null;
            if ($change !== null) {
                $changes[$change][] = (int)$row->id;
            }
        }
        if ($changes === []) {
            return [];
        }
        $all = array_merge(...array_values($changes));
        $byChange = [];
        foreach (self::around($all) as [$from, $to]) {
            foreach (self::entries($from, $to, '') as $row) {
                $change = self::noted($row)['change'] ?? '';
                if (isset($changes[$change])) {
                    $byChange[$change][] = $row;
                }
            }
        }
        $this->later(min($all) - self::NEAR);
        $out = [];
        foreach ($changes as $change => $ids) {
            $entries = $byChange[$change] ?? [];
            $what = $this->what($entries);
            $reason = $this->reason($what, $entries);
            $all = array_map(static fn (object $e): int => (int)$e->id, $entries);
            $columns = count(array_merge(...array_column($what['columns'] ?? [], 'ids')));
            $super = $reason === null && isset($what['rules']) && $this->gives($what['rules']['back']);
            foreach ($ids as $id) {
                $out[$id] = ['possible' => $reason === null, 'reason' => $reason, 'with' => array_values(array_diff($all, [$id])), 'columns' => $columns, 'needs_super_admin' => $super];
            }
        }

        return $out;
    }

    /**
     * The entries of the changes that requests made, for a page of df-system's change log; null where there is none,
     * or more than one (a trace id can be used again).
     *
     * @param array<int,array{0:string,1:?int,2:int,3:?string}> $asked trace id, user id and time of the request, and
     *                 the column the change log names (service.table.column), null for the settings
     * @return array<int,?int> by the same keys
     */
    public static function entriesOf(array $asked): array
    {
        return array_map(static fn (array $ids): ?int => count($ids) === 1 ? $ids[0] : null, self::allOf($asked));
    }

    /**
     * The same with one entry of each change.
     *
     * @return array<int,list<int>>
     */
    public static function allOf(array $asked): array
    {
        if ($asked === []) {
            return [];
        }
        $times = array_column($asked, 2);
        $rows = DB::table(Tables::ACTIVITY)
            ->whereBetween('created_at', [Time::fromTs(min($times) - 60), Time::fromTs(max($times) + 60)])
            ->where('meta', 'like', '%"undo":{"change":"%')->orderBy('id')->select(['id', 'target', 'meta', 'actor_id', 'created_at'])->lazyById(500);
        $traces = array_fill_keys(array_column($asked, 0), []);
        foreach ($rows as $row) {
            $meta = json_decode((string)$row->meta, true);
            $trace = $meta['trace'] ?? null;
            if (is_string($trace) && isset($traces[$trace])) {
                $traces[$trace][] = [
                    'id' => (int)$row->id, 'actor' => $row->actor_id === null ? null : (int)$row->actor_id, 'at' => (int)Time::ts($row->created_at),
                    'change' => $meta[Undo::META]['change'] ?? '', 'columns' => array_fill_keys(isset($meta['record']) ? [$meta['record']] : [(string)$row->target, ...($meta['columns'] ?? [])], true),
                    'alone' => isset($meta['record']), // the change log has it as an entry of its own (Callers\LaterColumns)
                ];
            }
        }

        return array_map(static function (array $one) use ($traces): array {
            [$trace, $actor, $at, $column] = $one;
            $changes = [];
            $names = $column === null;
            foreach ($traces[$trace] as $row) {
                if ($row['actor'] === $actor && abs($row['at'] - $at) <= 60 && (!$row['alone'] || isset($row['columns'][$column]))) {
                    $changes[$row['change']] ??= $row['id'];
                    $names = $names || isset($row['columns'][$column]);
                }
            }

            return $names ? array_values($changes) : [];
        }, $asked);
    }

    /** @return array{change?:string,columns?:list<array>,rules?:array} */
    private static function noted(object $row): array
    {
        $meta = is_string($row->meta) && str_contains($row->meta, '"undo":') ? json_decode($row->meta, true) : null;
        $undo = $meta[Undo::META] ?? null;

        return is_array($undo) && is_string($undo['change'] ?? null) ? $undo : [];
    }

    /**
     * @param non-empty-list<int> $ids
     * @return list<array{0:int,1:int}> where the other entries of the same changes are, without overlaps
     */
    private static function around(array $ids): array
    {
        sort($ids);
        $out = [];
        foreach ($ids as $id) {
            $last = array_key_last($out);
            if ($last !== null && $id - self::NEAR <= $out[$last][1] + 1) {
                $out[$last][1] = $id + self::NEAR;
            } else {
                $out[] = [$id - self::NEAR, $id + self::NEAR];
            }
        }

        return $out;
    }

    /** @return list<object> */
    private static function ofChange(int $id, string $change): array
    {
        return self::entries($id - self::NEAR, $id + self::NEAR, $change . '"');
    }

    /** @return list<object> */
    private static function entries(int $from, int $to, string $change): array
    {
        return DB::table(Tables::ACTIVITY)->whereBetween('id', [$from, $to])
            ->where('meta', 'like', '%"undo":{"change":"' . $change . '%')->orderBy('id')->get(['id', 'meta', 'text', 'target'])->all();
    }

    private function what(array $entries): array
    {
        $what = $entries === [] ? [] : array_diff_key(self::noted($entries[0]), ['change' => 1]);
        if (isset($what['rules']['then']['columns']) && (json_decode((string)$entries[0]->meta, true)['origin'] ?? null) === Origin::OTHERS_COVERED) {
            $what['rules'] = $this->withoutEnded($what['rules']);
        }

        return $what;
    }

    /**
     * Columns the server covered and that turned out not to be personal come as stored already: the others can still be
     * taken back. If that is so for all of them, nothing is left out.
     */
    private function withoutEnded(array $rules): array
    {
        $stored = ($this->rules ??= AccessRules::stored())->columns;
        $reach = $this->reach ??= new Reach();
        $ended = [];
        foreach ($rules['then']['columns'] as $row) {
            $place = self::placeOf($row);
            if (!$reach->column($place)?->sensitive && in_array($stored[$row['who']][$place]['gets'] ?? null, [null, CallerColumns::GENERAL], true)) {
                $ended[self::place($row)] = true;
            }
        }
        if (count($ended) === count($rules['then']['columns'])) {
            return $rules;
        }

        return array_map(static fn (array $side): array => ['columns' => array_values(array_filter($side['columns'], static fn (array $row): bool => !isset($ended[self::place($row)])))] + $side, $rules);
    }

    /** Why it cannot be taken back, or null. */
    private function reason(array $what, array $entries): ?string
    {
        if ($what === []) {
            return self::NOT_KEPT;
        }
        $reason = $this->broken($what);
        if ($reason === self::GONE || $reason === self::NOT_KEPT) {
            return $reason;
        }
        $change = (string)self::noted($entries[0])['change'];
        $this->later((int)$entries[0]->id);

        return $this->isTakenBack($change) ? self::TAKEN_BACK : ($reason ?? ($this->hasNewer($change, $what) ? self::CHANGED_SINCE : null));
    }

    /** Whether something is not as the change left it. */
    private function broken(array $what): ?string
    {
        $reason = isset($what['rules']) ? $this->reasonOfRules($what['rules']['then'], $what['rules']['back']) : null;
        if ($reason === null && isset($what['columns'])) {
            $now = Undo::columns(array_merge(...array_column($what['columns'], 'ids')));
            foreach ($what['columns'] as $group) {
                foreach ($group['ids'] as $id) {
                    $reason ??= !isset($now[$id]) ? self::GONE : ($now[$id] !== $group['then'] ? self::CHANGED_SINCE : null);
                }
            }
        }

        return $reason;
    }

    /**
     * Reads which changes were made from one entry on, what they set, and which of them still stand: one that
     * was taken back does not, unless taking it back was taken back as well.
     */
    private function later(int $from): void
    {
        if ($this->since !== null && $this->since <= $from) {
            return;
        }
        $this->since = $from;
        $this->later = $this->setBy = $changeOf = [];
        DB::table(Tables::ACTIVITY)->where('id', '>=', $from)
            ->where(static fn ($q) => $q->where('meta', 'like', '%"undo":{"change":"%')->orWhere('meta', 'like', '%"undoes":%'))
            ->select(['id', 'meta'])->chunkById(500, function ($rows) use (&$changeOf): void {
                foreach ($rows as $row) {
                    $noted = self::noted($row);
                    $change = (string)($noted['change'] ?? 'entry ' . $row->id);
                    $changeOf[(int)$row->id] = $change;
                    if (isset($this->later[$change])) {
                        continue;
                    }
                    $meta = json_decode((string)$row->meta, true);
                    $undoes = [];
                    foreach (array_merge([$meta['undoes'] ?? null], (array)($meta['undoes_with'] ?? [])) as $id) {
                        if (is_int($id) && isset($changeOf[$id])) {
                            $undoes[] = $changeOf[$id];
                        }
                    }
                    $this->later[$change] = ['id' => (int)$row->id, 'undoes' => $undoes, 'live' => true];
                    foreach (self::sets($noted) as $name) {
                        $this->setBy[$name][] = $change;
                    }
                }
            });
        foreach (array_reverse(array_keys($this->later)) as $change) {
            $one = $this->later[$change];
            foreach ($one['live'] ? $one['undoes'] : [] as $undone) {
                if ($this->later[$undone]['live']) {
                    $this->later[$undone] = ['live' => false, 'by' => $one['id']] + $this->later[$undone];
                }
            }
        }
    }

    /** @return list<string> names for the settings and columns a change touched */
    private static function sets(array $what): array
    {
        $back = $what['rules']['back'] ?? [];
        $names = array_map('strval', array_keys(array_diff_key($back, ['roles' => 1, 'columns' => 1])));
        foreach ($back['roles'] ?? [] as $role) {
            $names[] = 'role ' . $role['role_id'];
        }
        foreach ($back['columns'] ?? [] as $row) {
            $names[] = self::place($row);
        }
        foreach ($what['columns'] ?? [] as $group) {
            foreach ($group['ids'] as $id) {
                $names[] = 'column ' . $id;
            }
        }

        return $names;
    }

    private function isTakenBack(string $change): bool
    {
        return isset($this->later[$change]) && !$this->later[$change]['live'];
    }

    /**
     * Whether a later change that still stands set some of the same, also when it ended alike.
     *
     * @param array<string,int> $with changes that go back together with it, by name
     */
    private function hasNewer(string $change, array $what, array $with = []): bool
    {
        $mine = $this->later[$change]['id'] ?? 0;
        foreach (self::sets($what) as $name) {
            foreach ($this->setBy[$name] ?? [] as $other) {
                $one = $this->later[$other];
                // One that took back something later than this change left it as it was.
                $undid = $one['undoes'] === [] ? 0 : min(array_map(fn (string $c): int => $this->later[$c]['id'], $one['undoes']));
                if (!isset($with[$other]) && $one['id'] > $mine && $one['live'] && $undid <= $mine) {
                    return true;
                }
            }
        }

        return false;
    }

    private function reasonOfRules(array $then, array $back): ?string
    {
        if (!RoleEnforcement::storesCallers()) {
            return self::NOT_KEPT;
        }
        $rules = $this->rules ??= AccessRules::stored();
        $reach = $this->reach ??= new Reach();
        try {
            $same = CallersHandler::touched($rules, CallersHandler::restored($then, $rules, $reach)) === [];
            CallersHandler::restored($back, $rules, $reach);
            if (array_keys($then) === ['columns'] && array_filter($then['columns'], static fn (array $c): bool => $reach->column(self::placeOf($c)) !== null) === []) {
                return self::GONE;
            }

            return $same ? null : self::CHANGED_SINCE;
        } catch (BadRequestException $e) {
            return self::GONE;
        }
    }

    private function gives(array $back): bool
    {
        $rules = $this->rules ??= AccessRules::stored();
        $reach = $this->reach ??= new Reach();

        return $this->gives[json_encode($back)] ??= CallersHandler::restoreGives($rules, $back, $reach, $this->callers ??= CallerList::all($reach));
    }

    /** @param list<array{back:array,then:array,ids:list<int>}> $groups */
    private function decisionsBack(array $groups, array $entries): void
    {
        $ids = array_merge(...array_column($groups, 'ids'));
        $note = Undo::before($ids, true);
        $had = LaterColumns::had($entries);
        [$services, $done, $follows, $other] = Retry::transaction(static function () use ($groups, $had): array {
            $rules = Rules::load();
            $services = [];
            $done = [];
            $personal = $other = [];
            foreach ($groups as $group) {
                foreach (array_chunk($group['ids'], 200) as $chunk) {
                    $rows = DB::table(Tables::COLUMN)->whereIn('id', $chunk)->lockForUpdate()->get();
                    if (count($rows) !== count($chunk)) {
                        throw self::conflict(self::GONE);
                    }
                    foreach ($rows as $row) {
                        if (Undo::ofColumn($row) !== $group['then']) {
                            throw self::conflict(self::CHANGED_SINCE);
                        }
                        $set = self::fields($row, $group['back'], $rules);
                        DB::table(Tables::COLUMN)->where('id', $row->id)->update($set);
                        $services[(int)$row->service_id] = true;
                        $is = ($set['verdict'] ?? $row->verdict) !== 'clear';
                        if ($is !== ($row->verdict !== 'clear')) {
                            $place = CallerColumns::place((int)$row->service_id, (string)$row->table_name, (string)$row->column_name);
                            $is ? $personal[] = $place : $other[] = $place;
                        }
                        // One entry for the columns with the same story.
                        $story = self::story($row, $group['back'], $set);
                        $done[json_encode($story)] ??= ['meta' => $story, 'columns' => []];
                        $done[json_encode($story)]['columns'][] = [(int)$row->service_id, (string)$row->table_name, (string)$row->column_name];
                    }
                }
            }

            return [array_keys($services), array_values($done), LaterColumns::follow($personal, $other, $had), $other];
        });
        foreach ($services as $service) {
            CallerColumns::withoutNeed($service);
        }
        PolicyVersion::bump();
        $after = $note?->after() ?? Undo::note([]);
        $names = DB::table('service')->whereIn('id', $services)->pluck('name', 'id')->all();
        $meta = LaterColumns::meta($follows, $other);
        foreach ($done as $one) {
            $columns = array_map(static fn (array $c): string => ColumnId::format((string)($names[$c[0]] ?? $c[0]), $c[1], $c[2]), $one['columns']);
            Activity::log(
                'decision',
                'Took back: ' . Sentences::said((string)$entries[0]->text),
                count($columns) === 1 ? $columns[0] : null,
                $one['meta'] + ['count' => count($columns)] + (count($columns) === 1 ? [] : ['columns' => ColumnHandler::listed($columns)]) + $meta + $after->meta()
            );
        }
        LaterColumns::tell($follows);
    }

    /** What taking back means for a column, in the words of ColumnHandler's own entries. */
    private static function story(object $row, array $back, array $set): array
    {
        $was = Undo::ofColumn($row);
        if (array_diff_key($was, ['format' => 1]) === array_diff_key($back, ['format' => 1])) {
            return ['format' => $back['format']];
        }

        return $back['by'] === 'scan'
            ? ['from' => $row->class, 'to' => $set['class'], 'undecided' => true, 'verdict' => $set['verdict']]
            : ['from' => $row->class, 'to' => $back['class']] + ($back['reason'] === null ? [] : ['reason' => $back['reason']]);
    }

    /** The fields of dm_column that make a column what it was. */
    private static function fields(object $row, array $back, Rules $rules): array
    {
        $set = ['updated_at' => now()] + (ColumnFormats::stored() && $row->{ColumnFormats::COLUMN} !== $back['format'] ? ColumnFormats::set($back['format']) : []);
        if ($back['by'] === 'scan') {
            if ($row->source !== 'admin') {
                return $set;
            }

            // The scan may have looked at it again since: what it says now counts.
            return $set + ScanVerdict::restore($row, $rules) + ['decided_by_id' => null, 'decided_by' => null, 'decided_at' => null]
                + (ScanVerdict::stored() ? [ScanVerdict::REASON => null, ScanVerdict::COLUMN => null] : []);
        }
        $class = Catalog::has($back['class']) ? $back['class'] : null;
        $set += [
            'verdict' => $back['verdict'], 'class' => $class, 'tier' => $class === null ? null : Catalog::tierOf($class), 'source' => 'admin',
            'decided_by_id' => $back['who_id'], 'decided_by' => $back['who'], 'decided_at' => Time::fromTs($back['at']),
        ];
        if (ScanVerdict::stored()) {
            $set[ScanVerdict::REASON] = $back['reason'];
            if ($row->source !== 'admin') {
                $set[ScanVerdict::COLUMN] = ScanVerdict::snapshot((array)$row);
            }
        }

        return $set;
    }

    private static function conflict(string $reason): ConflictResourceException
    {
        return new ConflictResourceException(self::MESSAGES[$reason], null, null, ['reason' => $reason]);
    }
}
