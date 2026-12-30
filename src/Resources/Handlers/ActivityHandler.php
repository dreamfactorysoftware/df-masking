<?php

namespace DreamFactory\Core\Masking\Resources\Handlers;

use DreamFactory\Core\Exceptions\BadRequestException;
use DreamFactory\Core\Masking\Support\Actions;
use DreamFactory\Core\Masking\Support\Activity;
use DreamFactory\Core\Masking\Support\Origin;
use DreamFactory\Core\Masking\Support\Sentences;
use DreamFactory\Core\Masking\Support\Tables;
use DreamFactory\Core\Masking\Support\TakenBack;
use DreamFactory\Core\Masking\Support\Time;
use Illuminate\Database\Query\Builder;
use Illuminate\Support\Facades\DB;

/**
 * GET system/data_masking/activity?kind=&limit=&before= : newest first, default 200, max 1000.
 * `kind` takes one kind or a comma list (mode,decision,access,scan,blocked,rule,baseline,preview);
 * `before` an activity id (rows older than it: the next page). `has_more` says whether older rows
 * of the same kinds exist. Rule rows also carry `match` (name|value, from meta), so the admin app
 * can read their target, the pattern, back as the rule's sentence. `origin` is where it came from
 * (see Support\Origin; null for rows of older versions). With undo=true each entry says
 * whether it can be taken back now (`undo`, see UndoHandler) and which one it took back (`undoes`).
 *
 * With grouped=true there is one row per action instead: everything one request, or all requests with the
 * same change_id, wrote (`entries`), with one `undo` for all of it, and `undone` once it was taken back. Its
 * `text` is about all of them (`says_all`, see Sentences).
 */
final class ActivityHandler
{
    public const DEFAULT_LIMIT = 200;
    public const MAX_LIMIT = 1000;

    /** Rows of one action that are listed; `count` has all. */
    public const ENTRIES = 100;

    /** @throws BadRequestException */
    public function list(mixed $kind, mixed $limit, mixed $before = null, mixed $undo = null, mixed $grouped = null): array
    {
        $query = DB::table(Tables::ACTIVITY);
        $kinds = [];

        if ($kind !== null && $kind !== '') {
            $kinds = array_values(array_filter(array_map('trim', explode(',', (string)$kind)), 'strlen'));
            $unknown = array_diff($kinds, Activity::KINDS);
            if ($unknown !== []) {
                throw new BadRequestException('Unknown activity kind: ' . implode(', ', $unknown) . '. Use ' . implode(', ', Activity::KINDS) . '.');
            }
            $query->whereIn('kind', $kinds);
        }

        $n = self::DEFAULT_LIMIT;
        if ($limit !== null && $limit !== '') {
            if (filter_var($limit, FILTER_VALIDATE_INT) === false || (int)$limit < 1) {
                throw new BadRequestException('limit must be a positive integer.');
            }
            $n = min(self::MAX_LIMIT, (int)$limit);
        }

        if ($before !== null && $before !== '') {
            if (filter_var($before, FILTER_VALIDATE_INT) === false || (int)$before < 1) {
                throw new BadRequestException('before must be an activity id.');
            }
            $query->where('id', '<', (int)$before);
        }

        $undo = self::flag('undo', $undo);
        if (self::flag('grouped', $grouped)) {
            return self::grouped($query, $kinds, $n, $undo) + ['since' => Time::iso(DB::table(Tables::ACTIVITY)->orderBy('id')->value('created_at'))];
        }

        // Ids grow with time (rows are only ever appended), so id order is time order and pages
        // never overlap or skip rows that share a timestamp.
        $rows = $query->orderByDesc('id')->limit($n + 1)
            ->get(['id', 'created_at', 'actor', 'kind', 'text', 'target', 'meta'])->all();
        $hasMore = count($rows) > $n;
        $rows = array_slice($rows, 0, $n);

        $possible = $undo ? (new UndoHandler())->possible($rows) : [];

        $out = [];
        foreach ($rows as $row) {
            $event = self::event($row);
            if ($undo) {
                $event['undo'] = $possible[$event['id']] ?? ['possible' => false, 'reason' => UndoHandler::NOT_KEPT, 'with' => [], 'columns' => 0, 'needs_super_admin' => false];
                $event['undoes'] = self::undoes($row->meta);
            }
            $out[] = $event;
        }

        return ['resource' => $out, 'has_more' => $hasMore];
    }

    private static function event(object $row): array
    {
        $event = [
            'id' => (int)$row->id,
            'at' => Time::iso($row->created_at),
            'actor' => (string)$row->actor,
            'kind' => (string)$row->kind,
            'text' => Sentences::said((string)$row->text),
            'target' => $row->target === null ? null : (string)$row->target,
            'origin' => self::origin($row->meta),
        ];
        if ($event['kind'] === 'rule' && null !== ($match = self::ruleMatch($row->meta))) {
            $event['match'] = $match;
        }

        return $event;
    }

    /** One page of actions: the filters choose the rows, and an action with one of them is listed with all of its rows. */
    private static function grouped(Builder $query, array $kinds, int $n, bool $undo): array
    {
        $first = null;
        $seen = $found = [];
        $more = false;
        (clone $query)->select(['id'])->chunkByIdDesc(self::DEFAULT_LIMIT, function ($rows) use (&$first, &$seen, &$found, &$more, $n, $kinds): bool {
            $ids = array_map(static fn (object $row): int => (int)$row->id, $rows->all());
            $first ??= $ids[0];
            $actions = Actions::with($ids);
            foreach ($ids as $id) {
                if (isset($seen[$id]) || !isset($actions[$id])) {
                    continue;
                }
                if (count($found) === $n) {
                    $more = true;

                    return false;
                }
                $of = array_reverse($actions[$id]);
                $all = array_map(static fn (object $row): int => (int)$row->id, $of);
                $seen += array_fill_keys($all, true);
                // A page before this one had it when one of its newer rows matches as well.
                if (!array_filter($of, static fn (object $row): bool => (int)$row->id > $first && ($kinds === [] || in_array($row->kind, $kinds, true)))) {
                    $found[$id] = $of;
                }
            }

            return true;
        });
        $together = (new UndoHandler())->possibleTogether(array_map(static fn (int $id): array => [$id], array_combine(array_keys($found), array_keys($found))));
        $out = [];
        foreach ($found as $id => $of) {
            $entries = array_map(self::event(...), $of);
            $state = $together[$id];
            $out[] = [
                'id' => $id,
                'text' => Sentences::together(array_reverse($of)),
                'target' => count(array_unique(array_column($entries, 'target'))) > 1 ? null : $entries[0]['target'],
            ] + $entries[0] + [
                'says_all' => true,
                'undoes' => self::undoes($of[0]->meta),
                'undone' => $state['undone'] === null ? null : $state['undone'] + TakenBack::stood(Time::ts(end($of)->created_at), Time::ts($state['undone']['at'])),
                'count' => count($entries),
                'entries' => array_slice($entries, 0, self::ENTRIES),
            ] + ($undo ? ['undo' => array_diff_key($state, ['undone' => 1])] : []);
        }

        return ['resource' => $out, 'has_more' => $more];
    }

    /** @throws BadRequestException */
    private static function flag(string $name, mixed $value): bool
    {
        return filter_var($value ?? false, FILTER_VALIDATE_BOOLEAN, FILTER_NULL_ON_FAILURE)
            ?? throw new BadRequestException("$name must be true or false.");
    }

    private static function origin(mixed $meta): ?string
    {
        $meta = is_string($meta) ? json_decode($meta, true) : null;

        return $meta['origin'] ?? (($meta['via'] ?? null) === 'cli' ? Origin::COMMAND_LINE : null);
    }

    /** The entry this one took back. */
    private static function undoes(mixed $meta): ?int
    {
        $id = is_string($meta) && str_contains($meta, '"undoes":') ? json_decode($meta, true)['undoes'] ?? null : null;

        return is_int($id) ? $id : null;
    }

    /** A rule row's match from its meta; null when it has none (rows logged before it was). */
    private static function ruleMatch(mixed $meta): ?string
    {
        $decoded = is_string($meta) ? json_decode($meta, true) : null;
        $match = is_array($decoded) ? ($decoded['match'] ?? null) : null;

        return in_array($match, ['name', 'value'], true) ? $match : null;
    }
}
