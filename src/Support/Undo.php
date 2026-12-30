<?php

namespace DreamFactory\Core\Masking\Support;

use DreamFactory\Core\Masking\Resources\Handlers\CallersHandler;
use DreamFactory\Core\Masking\Scanner\ScanVerdict;
use DreamFactory\Core\Utility\TraceId;
use Illuminate\Support\Facades\DB;

/**
 * What an entry of the activity log needs to be taken back later: the settings a change touched, as
 * they were and as it left them.
 *
 * Kept in dm_activity.meta with the first entry of the change; further entries of the same change name
 * it (`change`). A change with too much to keep, and one made before this version, cannot be taken back.
 * See Resources\Handlers\UndoHandler.
 */
final class Undo
{
    public const META = 'undo';

    /** Why somebody took a change back, in the meta of the entries that tell of it. */
    public const WHY = 'undo_note';

    private const WHY_LENGTH = 200;

    /** Room in dm_activity.meta (64 KB) next to what the entry itself notes. */
    private const MAX_BYTES = 20000;

    /** The entry that is being taken back now: the entries written meanwhile name it. */
    private static ?int $takesBack = null;

    private static ?string $why = null;

    /** @var list<int> entries of further changes that go back together with it */
    private static array $with = [];

    /** @var array{rules:?AccessRules,columns:array<int,array>} */
    private array $before;

    /** @param list<int> $columnIds dm_column ids */
    private function __construct(private readonly array $columnIds, bool $rules)
    {
        $this->before = ['rules' => $rules ? self::rules() : null, 'columns' => self::columns($columnIds)];
    }

    /**
     * Notes how things are before a change.
     *
     * @param list<int> $columnIds dm_column ids the change may touch
     * @param bool      $rules     whether it may touch who gets masked values
     */
    public static function before(array $columnIds, bool $rules): ?self
    {
        try {
            return new self($columnIds, $rules);
        } catch (\Throwable $e) {
            return null; // the change goes on, and cannot be taken back
        }
    }

    /** What to add to the meta of each entry of the change, in turn. Call after it is written. */
    public function after(): UndoNote
    {
        try {
            $what = [];
            $now = self::columns($this->columnIds);
            $groups = [];
            foreach ($this->before['columns'] as $id => $was) {
                if (isset($now[$id]) && $now[$id] !== $was) {
                    if (!in_array($now[$id]['who_id'] ?? null, [null, $was['who_id'] ?? null, Caller::current()->userId()], true)) {
                        return self::note([]); // somebody else decided at the same time
                    }
                    $key = json_encode([$was, $now[$id]]);
                    $groups[$key] ??= ['back' => $was, 'then' => $now[$id], 'ids' => []];
                    $groups[$key]['ids'][] = $id;
                }
            }
            if ($groups !== []) {
                $what['columns'] = array_values($groups);
            }
            if ($this->before['rules'] !== null) {
                $after = self::rules();
                if ($after !== null && $this->columnIds !== []) {
                    $after = self::withoutLinks($this->before['rules'], $after);
                }
                $what += $after === null ? [] : self::ofRules($this->before['rules'], $after);
            }

            return self::note($what);
        } catch (\Throwable $e) {
            return self::note([]);
        }
    }

    /**
     * All that a decision about columns does to who gets masked values: keys that were masked for the sake of a
     * linked column are not any more, and holds end (CallerColumns::withoutNeed()). Whatever else differs, somebody
     * changed at the same time.
     */
    private static function withoutLinks(AccessRules $before, AccessRules $after): AccessRules
    {
        $only = clone $before;
        foreach ($before->columns as $who => $places) {
            foreach ($places as $place => $one) {
                $is = $after->columns[$who][$place] ?? null;
                $held = in_array($one['gets'], [CallerColumns::HELD, CallerColumns::GENERAL], true);
                if (($one['class'] !== null || $held) && $is === null) {
                    unset($only->columns[$who][$place]);
                } elseif ($held && $is !== null && $is['gets'] === $one['gets'] && $is['class'] === null) {
                    $only->columns[$who][$place] = $is; // held for its own sake only
                }
            }
        }

        return $only;
    }

    /** @return array{rules?:array{back:array,then:array}} what changed between two states of who gets masked values */
    public static function ofRules(AccessRules $before, AccessRules $after): array
    {
        [$back, $then] = [CallersHandler::touched($before, $after), CallersHandler::touched($after, $before)];
        unset($then['roles']);
        foreach ($back['roles'] ?? [] as $role) {
            $then['roles'][] = ['role_id' => $role['role_id']] + $after->role($role['role_id']);
        }

        // Real values given to single administrators for a time are not among these settings.
        return $back === [] || $before->grants != $after->grants ? [] : ['rules' => ['back' => $back, 'then' => $then]];
    }

    /** @param array $what columns and rules, see after() */
    public static function note(array $what): UndoNote
    {
        if ($what !== []) {
            $json = json_encode($what);
            $what = $json === false || strlen($json) > self::MAX_BYTES ? [] : $what;
        }
        $common = ['trace' => TraceId::get()] + (self::$takesBack === null ? [] : ['undoes' => self::$takesBack])
            + (self::$with === [] ? [] : ['undoes_with' => self::$with])
            + (self::$takesBack === null || self::$why === null ? [] : [self::WHY => self::$why]);

        return new UndoNote($what, $common);
    }

    /**
     * Runs $work; the entries it writes say that they take back $entry.
     *
     * @param list<int> $with one entry of each further change that goes back together with it
     */
    public static function taking(int $entry, \Closure $work, array $with = [], ?string $why = null): mixed
    {
        $why = trim((string)preg_replace('/\s+/u', ' ', (string)$why));
        self::$why = $why === '' ? null : mb_substr($why, 0, self::WHY_LENGTH);
        self::$takesBack = $entry;
        self::$with = $with;
        try {
            return $work();
        } finally {
            self::$takesBack = self::$why = null;
            self::$with = [];
        }
    }

    /**
     * What a person decided about columns, without what the scan says of them.
     *
     * @param list<int> $ids
     * @return array<int,array> dm_column id => {by: person|scan, verdict?, class?, reason?, who_id?, who?, at?, format}
     */
    public static function columns(array $ids): array
    {
        $fields = array_merge(
            ['id', 'verdict', 'class', 'source', 'decided_by_id', 'decided_by', 'decided_at'],
            ScanVerdict::stored() ? [ScanVerdict::REASON] : [],
            ColumnFormats::stored() ? [ColumnFormats::COLUMN] : []
        );
        $out = [];
        foreach (array_chunk($ids, 500) as $chunk) {
            foreach (DB::table(Tables::COLUMN)->whereIn('id', $chunk)->get($fields) as $row) {
                $out[(int)$row->id] = self::ofColumn($row);
            }
        }

        return $out;
    }

    public static function ofColumn(object $row): array
    {
        $format = ['format' => $row->{ColumnFormats::COLUMN} ?? null];
        if ($row->source !== 'admin') {
            return ['by' => 'scan'] + $format;
        }

        return [
            'by' => 'person', 'verdict' => (string)$row->verdict, 'class' => $row->class, 'reason' => $row->{ScanVerdict::REASON} ?? null,
            'who_id' => $row->decided_by_id === null ? null : (int)$row->decided_by_id, 'who' => $row->decided_by, 'at' => Time::ts($row->decided_at),
        ] + $format;
    }

    private static function rules(): ?AccessRules
    {
        return RoleEnforcement::storesCallers() ? AccessRules::stored() : null;
    }
}
