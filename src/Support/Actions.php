<?php

namespace DreamFactory\Core\Masking\Support;

use Illuminate\Support\Facades\DB;

/**
 * Entries of the activity log that one action wrote: those of one request, or of all requests with the same change_id.
 * Same person, and not further apart than an action takes: an id that is used again later is another action.
 */
final class Actions
{
    /** Seconds between two entries of one request, and between two requests of one action, at most. */
    private const REQUEST = 60;
    private const ACTION = 600;

    /** Entries of one action are written near each other: this many ids apart at most. */
    private const NEAR = 500;

    private const FIELDS = ['id', 'created_at', 'actor', 'actor_id', 'kind', 'text', 'target', 'meta'];

    /**
     * @param list<int> $ids
     * @return array<int,list<object>> by each of these ids: all entries of its action, oldest first
     */
    public static function with(array $ids): array
    {
        $rows = [];
        foreach (self::around($ids) as [$from, $to]) {
            array_push($rows, ...DB::table(Tables::ACTIVITY)->whereBetween('id', [$from, $to])->orderBy('id')->get(self::FIELDS)->all());
        }
        $open = $actions = $of = [];
        foreach ($rows as $row) {
            [$name, $apart] = self::name($row);
            $time = (int)Time::ts($row->created_at);
            if (!isset($open[$name]) || $time - $open[$name][1] > $apart) {
                $open[$name] = [count($actions), $time];
            }
            $open[$name][1] = $time;
            $actions[$open[$name][0]][] = $row;
            $of[(int)$row->id] = $open[$name][0];
        }
        $out = [];
        foreach ($ids as $id) {
            if (isset($of[$id])) {
                $out[$id] = $actions[$of[$id]];
            }
        }

        return $out;
    }

    /** @return array{0:string,1:int} what the entries of the action have in common, and how far apart they may be */
    private static function name(object $row): array
    {
        $meta = is_string($row->meta) ? json_decode($row->meta, true) : null;
        foreach (['action' => self::ACTION, 'trace' => self::REQUEST] as $field => $apart) {
            if (is_string($meta[$field] ?? null)) {
                return [json_encode([$field, $meta[$field], $row->actor_id]), $apart];
            }
        }

        return ['entry ' . $row->id, 0];
    }

    /**
     * @param list<int> $ids
     * @return list<array{0:int,1:int}> where the other entries of the same actions are, without overlaps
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

    private function __construct()
    {
    }
}
