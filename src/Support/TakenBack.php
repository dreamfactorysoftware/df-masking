<?php

namespace DreamFactory\Core\Masking\Support;

use Illuminate\Support\Facades\DB;

/**
 * Entries of the activity log whose change was taken back, as far as that still holds: taking it back may have been
 * taken back as well. A change that stood for a few minutes only was tried, more than made.
 */
final class TakenBack
{
    /** Taken back within so many seconds: tried. The same in the change log of df-system. */
    public const TRIED = 600;

    /** Most changes looked at for one answer. */
    private const MOST = 500;

    /** Entries of one change are written together (UndoHandler). */
    private const NEAR = 500;

    private function __construct()
    {
    }

    /** @return array{after_seconds:int,tried:bool} how long a change stood */
    public static function stood(?int $from, ?int $until): array
    {
        $seconds = max(0, (int)$until - (int)$from);

        return ['after_seconds' => $seconds, 'tried' => $from !== null && $until !== null && $seconds <= self::TRIED];
    }

    /**
     * @param int $since time from which changes were taken back
     * @return array{undone:array<int,array{id:int,at:?string,actor:string,note:?string,after_seconds:int,tried:bool}>,undoes:array<int,array{id:int,tried:bool}>}
     *         `undone`: entries of changes that were taken back, by whom and why; `undoes`: the entries that tell of taking back, with the entry it took back
     */
    public static function since(int $since): array
    {
        $rows = DB::table(Tables::ACTIVITY)->where('created_at', '>=', Time::fromTs($since))->where('meta', 'like', '%"undoes":%')
            ->orderByDesc('id')->limit(self::MOST)->get(['id', 'created_at', 'actor', 'meta']);
        $undone = $undoes = $done = [];
        foreach ($rows as $row) { // the last first: what it took back does not stand
            $meta = json_decode((string)$row->meta, true) ?: [];
            $of = [(int)($meta['undoes'] ?? 0), ...array_map('intval', (array)($meta['undoes_with'] ?? []))];
            $change = $meta[Undo::META]['change'] ?? $row->id;
            $isBack = isset($undone[(int)$row->id]);
            foreach ($isBack || isset($done[$change]) ? [] : $of as $id) {
                foreach (self::entriesOf($id) as $entry) {
                    $undone[(int)$entry->id] ??= [
                        'id' => (int)$row->id, 'at' => Time::iso($row->created_at), 'actor' => (string)$row->actor, 'note' => $meta[Undo::WHY] ?? null,
                    ] + self::stood(Time::ts($entry->created_at), Time::ts($row->created_at));
                }
            }
            $done[$change] = true;
            $undoes[(int)$row->id] = ['id' => $of[0], 'tried' => !$isBack && ($undone[$of[0]]['tried'] ?? false)];
        }

        return ['undone' => $undone, 'undoes' => $undoes];
    }

    /** @return list<object> the entries of the change one of them tells of */
    private static function entriesOf(int $id): array
    {
        $change = json_decode((string)DB::table(Tables::ACTIVITY)->where('id', $id)->value('meta'), true)[Undo::META]['change'] ?? null;

        return !is_string($change) ? [] : DB::table(Tables::ACTIVITY)->whereBetween('id', [$id - self::NEAR, $id + self::NEAR])
            ->where('meta', 'like', '%"undo":{"change":"' . $change . '"%')->get(['id', 'created_at'])->all();
    }
}
