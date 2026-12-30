<?php

namespace DreamFactory\Core\Masking\Callers;

use DreamFactory\Core\Masking\Baselines\State;
use DreamFactory\Core\Masking\Resources\Handlers\CallersHandler;
use DreamFactory\Core\Masking\Support\AccessRules;
use DreamFactory\Core\Masking\Support\CallerColumns;
use DreamFactory\Core\Masking\Support\EffectiveValues;
use DreamFactory\Core\Masking\Support\RoleEnforcement;
use DreamFactory\Core\Masking\Support\Subject;
use Illuminate\Support\Facades\DB;

/**
 * What a change of the settings means for the callers: who gets something else than before.
 *
 * For DreamFactory's change log (package df-system), which looks for this class by name: capture()
 * before a request, changes() after it. Settings that change nothing for anybody are in none of it, but for a column
 * somebody decided about for one caller, who got it before as well (from `undecided`).
 */
final class Effects
{
    /** Most lines told about one change. */
    private const MOST = 500;

    private function __construct()
    {
    }

    /** The settings now, to be handed to changes() as they are; null when they cannot be told apart by caller. */
    public static function capture(): ?object
    {
        try {
            return RoleEnforcement::storesCallers() ? AccessRules::stored() : null;
        } catch (\Throwable $e) {
            return null;
        }
    }

    /**
     * Who gets something else than at the time of capture(). `id` and `caller` are null for new keys.
     * kind: new_keys (all values, or one column with `column`), caller (all values of a caller) or caller_column (one column of it). A single
     * administrator is named (id "admin:7") where only their own access changed.
     *
     * @return list<array{kind:string,id:?string,caller:?string,column:?string,from:string,to:string}> values: masked, real,
     *         partly (real but for restricted classes), or undecided (real because nobody has decided about the column)
     */
    public static function changes(object $before): array
    {
        $after = self::capture();
        if (!$before instanceof AccessRules || !$after instanceof AccessRules) {
            return [];
        }
        if (LaterColumns::isRecorded()) {
            // What the server covered itself meanwhile is recorded on its own.
            $after = clone $after;
            foreach (CallerColumns::byServer() as $who => $places) {
                foreach (array_keys($places) as $place) {
                    $had = $before->columns[$who][$place] ?? null;
                    if ($had === null) {
                        unset($after->columns[$who][$place]);
                    } elseif ($had['gets'] === CallerColumns::GENERAL) {
                        $after->columns[$who][$place] = $had;
                    }
                }
            }
        }
        $out = [];
        $line = static function (string $kind, ?string $id, ?string $caller, ?string $column, string $from, string $to) use (&$out): void {
            $out[] = ['kind' => $kind, 'id' => $id, 'caller' => $caller, 'column' => $column, 'from' => $from, 'to' => $to];
        };
        if (($before->mode === 'on') !== ($after->mode === 'on')) {
            $line('new_keys', null, null, null, self::newKeys($before), self::newKeys($after));
        }
        $reach = new Reach();
        foreach (CallersHandler::newKeysMoved($before, $after, $reach) as $c) {
            $line('new_keys', null, null, "{$c['service']}.{$c['table']}.{$c['column']}", $c['now'], $c['then']);
        }
        $admins = [];
        foreach (CallersHandler::moved($before, $after, CallerList::all($reach), $reach) as $m) {
            $caller = $m['caller'];
            $id = $caller['kind'] . ':' . $caller['id'];
            $from = self::word($m['from']);
            $to = self::word($m['to']);
            if ($m['whole'] && $from !== $to) {
                $line('caller', $id, $caller['name'], null, $from, $to);
                $admins[$caller['kind']] = true;
            }
            foreach ($m['columns'] as $c) {
                // What follows from the caller as a whole is not said again.
                if (!$m['whole'] || $c['to'] !== $to) {
                    $line('caller_column', $id, $caller['name'], "{$c['service']}.{$c['table']}.{$c['column']}", $c['from'], $c['to']);
                }
            }
        }
        foreach (CallersHandler::settled($before, $after, CallerList::all($reach), $reach) as $one) {
            foreach ($one['columns'] as $c) {
                $line('caller_column', $one['caller']['kind'] . ':' . $one['caller']['id'], $one['caller']['name'], "{$c['service']}.{$c['table']}.{$c['column']}", $c['from'], $c['to']);
            }
        }
        if (!isset($admins[CallerList::ADMINS]) && $before->grants != $after->grants) {
            [$was, $is] = [EffectiveValues::with($before), EffectiveValues::with($after)];
            $ids = array_keys($before->grants + $after->grants);
            foreach (DB::table('user')->whereIn('id', $ids)->orderBy('id')->get(['id', 'name', 'first_name', 'last_name', 'email']) as $row) {
                $who = Subject::admin((int)$row->id);
                [$from, $to] = [$was->getsReal($who, null), $is->getsReal($who, null)];
                if ($from !== $to) {
                    $line('caller', 'admin:' . $row->id, State::personName($row), null, $from ? CallerPlan::REAL : CallerPlan::MASKED, $to ? CallerPlan::REAL : CallerPlan::MASKED);
                }
            }
        }

        return array_slice($out, 0, self::MOST);
    }

    private static function newKeys(AccessRules $rules): string
    {
        return $rules->mode === 'on' ? CallerPlan::MASKED : CallerPlan::REAL;
    }

    /** @param array{values:string,except_restricted:bool} $values */
    private static function word(array $values): string
    {
        return $values['except_restricted'] ? 'partly' : $values['values'];
    }
}
