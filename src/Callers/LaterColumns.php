<?php

namespace DreamFactory\Core\Masking\Callers;

use DreamFactory\Core\Masking\Resources\Handlers\CallersHandler;
use DreamFactory\Core\Masking\Resources\Handlers\ColumnHandler;
use DreamFactory\Core\Masking\Support\AccessRules;
use DreamFactory\Core\Masking\Support\Activity;
use DreamFactory\Core\Masking\Support\CallerColumns;
use DreamFactory\Core\Masking\Support\Catalog;
use DreamFactory\Core\Masking\Support\Origin;
use DreamFactory\Core\Masking\Support\PolicyVersion;
use DreamFactory\Core\Masking\Support\Settings;
use DreamFactory\Core\Masking\Support\Subject;
use DreamFactory\Core\Masking\Support\Tables;
use DreamFactory\Core\Masking\Support\Undo;
use DreamFactory\Core\Utility\TraceId;
use Illuminate\Database\UniqueConstraintViolationException;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;

/**
 * A personal column that becomes known later is covered for a caller that has columns of its own and gets every other
 * personal column it can read covered.
 *
 * What follows is stored like any other column of the caller (dm_caller_column), with CallerColumns::BY_SERVER in `via`,
 * in the transaction that makes the column known as personal. So calls, the list of callers, drafts and reports read the
 * same rows, and a call costs nothing more.
 *
 * It is for single roles and their AI sessions, and for columns that became known after the migration 2026_12_29_000003.
 * What somebody settled for the caller stays. Where the column turns out not to be personal, or goes, the row goes too.
 */
final class LaterColumns
{
    /** The last column known when this was introduced. */
    public const SINCE = 'later_columns_since';

    /** Records changes (package df-system). */
    private const CHANGE_LOG = 'DreamFactory\\Core\\System\\Components\\ChangeLog';
    private const FIELDS = 'DreamFactory\\Core\\System\\Components\\ChangeLogFields';

    /** Longest name of a record in the change log. */
    private const RECORD_LENGTH = 180;

    /** So many columns are one change: what it takes to take them back has to fit into its entry (Undo). */
    private const MOST_TOLD = 40;

    private const NOTHING = ['covered' => [], 'ended' => []];

    /** In the meta of a decision that columns are not personal: for whom the server had covered them, as rows of [caller, service id, table, column]. */
    private const HAD = 'had_covered';
    private const MOST_HAD = 200;

    private function __construct()
    {
    }

    /** True once the migration has run. */
    public static function available(): bool
    {
        return self::since() !== null && CallerColumns::storesVia();
    }

    private static function since(): ?int
    {
        $since = Settings::get(self::SINCE);

        return is_int($since) ? $since : null;
    }

    /** Whether there is a caller this can be about. Reads nothing but the settings every call has at hand. */
    public static function concernsAnybody(): bool
    {
        return self::roles(Settings::callersWithColumns()) !== [] && self::since() !== null;
    }

    /**
     * @param array<string,bool> $callers CallerColumns::callers()
     * @return list<int> the roles with covered columns of their own, or with AI sessions that have some
     */
    private static function roles(array $callers): array
    {
        $roles = [];
        foreach (array_keys(array_filter($callers)) as $who) {
            $role = Subject::fromKey((string)$who)?->roleId;
            if ($role !== null) {
                $roles[$role] = $role;
            }
        }

        return array_values($roles);
    }

    /**
     * Who gets which of these columns covered.
     *
     * @param list<string> $places columns that just became personal
     * @return array<string,list<string>> caller (Subject::key()) => places
     */
    public static function whoGets(AccessRules $rules, Reach $reach, array $places): array
    {
        $since = self::since();
        $new = [];
        $reach->load($places);
        foreach ($places as $place) {
            $row = $reach->column($place);
            if ($since !== null && $row !== null && $row->sensitive && (int)$row->id > $since) {
                $new[$place] = CallerColumns::parts($place);
            }
        }
        if ($new === []) {
            return [];
        }
        $rules = clone $rules;
        $gets = new Gets($rules, $reach);
        $callers = array_map('strval', array_keys($rules->columns));
        sort($callers); // a role before its AI sessions, which may be covered with it
        $out = [];
        foreach ($callers as $key) {
            $who = Subject::fromKey($key);
            if ($who?->roleId === null || $reach->roleName($who->roleId) === null) {
                continue;
            }
            $stored = array_map('strval', array_keys(array_filter($new, static fn (array $at, string $place): bool => $reach->mayRead($who, $at[0], $at[1])
                && $gets->column($who, $place) && !$gets->isAnswered($who, $place), ARRAY_FILTER_USE_BOTH)));
            if ($stored === [] || !self::coversAllBut($stored, $who, $rules, $gets, $reach)) {
                continue;
            }
            foreach ($stored as $place) {
                $rules->columns[$key][$place] = CallerColumns::row(CallerColumns::MASKED);
            }
            $out[$key] = $stored;
        }

        return $out;
    }

    /**
     * What a caller gets of a personal column that is added later, by these settings.
     *
     * @return array{gets:string,like:?string}|null Gets::MASKED or Gets::REAL, there with the place of a personal column
     *     that comes so already; null: it depends on the kind of the column, or there is no personal column it can read
     */
    public static function whatComes(Subject $who, Gets $gets, Reach $reach): ?array
    {
        $like = null;
        $reads = false;
        foreach ($reach->tables() as $table) {
            if (!$reach->mayRead($who, $table['service_id'], $table['table'])) {
                continue;
            }
            foreach ($table['columns'] as $row) {
                $reads = true;
                $like ??= self::comesStored($who, $row->place, $gets, $reach) ? $row->place : null;
            }
        }
        if (!$reads) {
            return null;
        }
        $real = array_unique(array_map(static fn (string $tier): bool => $gets->general($who, $tier), Catalog::tiers()));
        if ($real === [false] || ($like === null && self::coversAllBut([], $who, $gets->rules, $gets, $reach))) {
            return ['gets' => Gets::MASKED, 'like' => null];
        }

        return $real === [true] ? ['gets' => Gets::REAL, 'like' => $like] : null;
    }

    /**
     * Whether a personal column comes as it is stored. One that waits for a decision says nothing about what somebody
     * wants for the caller, unless it was settled for this caller.
     */
    private static function comesStored(Subject $who, string $place, Gets $gets, Reach $reach): bool
    {
        return $gets->column($who, $place) && ($gets->isAnswered($who, $place) || !$reach->isOpen($place));
    }

    /** Whether a caller gets every personal column it can read covered, besides these, and one of them by a setting of its own. */
    private static function coversAllBut(array $places, Subject $who, AccessRules $rules, Gets $gets, Reach $reach): bool
    {
        $places = array_flip($places);
        $own = false;
        foreach ($reach->tables() as $table) {
            if (!$reach->mayRead($who, $table['service_id'], $table['table'])) {
                continue;
            }
            foreach ($table['columns'] as $row) {
                if (isset($places[$row->place])) {
                    continue;
                }
                if (self::comesStored($who, $row->place, $gets, $reach)) {
                    return false;
                }
                foreach ([$who, $who->behind()] as $one) {
                    $own = $own || CallerColumns::covers($rules->columns[$one->key()][$row->place]['gets'] ?? null);
                }
            }
        }

        return $own;
    }

    /**
     * To be called in the transaction that changes what is known of columns, once it is written; tell() what comes back
     * when the transaction is through.
     *
     * @param list<string> $personal places that were not personal, or not known, and are now
     * @param list<string> $other    places that were personal and are not, or are gone
     * @param array<string,list<string>>|null $only had(): a decision is taken back, so nobody else gets them covered with that
     * @return array{covered:array<string,list<string>>,ended:array<string,list<string>>} caller => places
     */
    public static function follow(array $personal, array $other = [], ?array $only = null): array
    {
        if (($personal === [] && $other === []) || !self::available()) {
            return self::NOTHING;
        }
        $callers = CallerColumns::callers();
        if (!in_array(true, $callers, true)) {
            return self::NOTHING;
        }

        return ['covered' => self::cover($personal, self::roles($callers), $only), 'ended' => $other === [] ? [] : self::end($other)];
    }

    /** @param array{covered:array,ended:array} $some @param array{covered:array,ended:array} $more */
    public static function together(array $some, array $more): array
    {
        return array_merge_recursive($some, $more);
    }

    /**
     * For the entry of a decision: who had these columns covered by the server, so that taking it back restores that.
     *
     * @param array{covered:array,ended:array} $what follow()
     * @param list<string> $other places that are not personal any more
     */
    public static function meta(array $what, array $other): array
    {
        $had = [];
        foreach ($what['ended'] as $who => $places) {
            foreach ($places as $place) {
                $had[] = [(string)$who, ...CallerColumns::parts($place)];
            }
        }

        return $other === [] || count($had) > self::MOST_HAD || ($had === [] && !self::concernsAnybody()) ? [] : [self::HAD => $had];
    }

    /**
     * @param list<object> $entries of the activity log, with their meta
     * @return array<string,list<string>>|null caller => places; null where the entries do not say
     */
    public static function had(array $entries): ?array
    {
        $out = null;
        foreach ($entries as $entry) {
            $had = json_decode((string)$entry->meta, true)[self::HAD] ?? null;
            if ($had === null) {
                continue;
            }
            $out ??= [];
            foreach ($had as [$who, $service, $table, $column]) {
                $out[$who][] = CallerColumns::place((int)$service, (string)$table, (string)$column);
            }
        }

        return $out;
    }

    /**
     * @param list<int> $roles
     * @param array<string,list<string>>|null $only
     */
    private static function cover(array $places, array $roles, ?array $only): array
    {
        $rows = $places === [] || $roles === [] ? [] : DB::table('role_service_access')->whereIn('role_id', $roles)
            ->get(['role_id', 'service_id', 'component', 'verb_mask', 'requestor_mask'])->groupBy('role_id')->map(static fn ($of): array => $of->all())->all();
        $read = false;
        foreach ($rows as $access) {
            foreach ($places as $place) {
                [$service, $table] = CallerColumns::parts($place);
                $read = $read || Reach::mayGet($access, $service, $table);
            }
        }
        if (!$read) {
            return [];
        }
        $out = [];
        foreach (self::whoGets(AccessRules::stored(), new Reach(), $places) as $who => $of) {
            foreach ($only === null ? $of : array_intersect($of, $only[$who] ?? []) as $place) {
                if (self::store((string)$who, $place)) {
                    $out[$who][] = $place;
                }
            }
        }

        return $out;
    }

    /** False where somebody has settled it meanwhile. */
    private static function store(string $who, string $place): bool
    {
        $set = ['gets' => CallerColumns::MASKED, 'class' => null, 'via' => CallerColumns::BY_SERVER, 'updated_by' => Activity::SYSTEM, 'updated_at' => now()];
        $row = DB::table(Tables::CALLER_COLUMN)->where('who', $who)->where('place', hash('sha256', $place));
        if ((clone $row)->where('gets', CallerColumns::GENERAL)->update($set) > 0) {
            return true;
        }
        [$service, $table, $column] = CallerColumns::parts($place);
        try {
            DB::transaction(static fn () => DB::table(Tables::CALLER_COLUMN)->insert($set + [
                'who' => $who, 'service_id' => $service, 'table_name' => $table, 'column_name' => $column, 'place' => hash('sha256', $place),
            ]));
        } catch (UniqueConstraintViolationException $e) {
            return false;
        }

        return true;
    }

    /** @return array<string,list<string>> */
    private static function end(array $places): array
    {
        $byHash = [];
        foreach ($places as $place) {
            $byHash[hash('sha256', $place)] = $place;
        }
        $found = [];
        foreach (array_chunk(array_keys($byHash), 500) as $chunk) {
            foreach (DB::table(Tables::CALLER_COLUMN)->whereIn('place', $chunk)->where('via', CallerColumns::BY_SERVER)->orderBy('id')->get(['id', 'who', 'place']) as $row) {
                $found[$byHash[$row->place]][(int)$row->id] = (string)$row->who;
            }
        }
        $out = [];
        foreach ($found as $place => $rows) {
            $place = (string)$place;
            [$service, $table, $column] = CallerColumns::parts($place);
            $now = DB::table(Tables::COLUMN)->where('service_id', $service)->where('table_name', $table)->whereIn('verdict', ['masked', 'review'])->pluck('column_name');
            if ($now->containsStrict($column)) {
                continue; // somebody gave it a kind meanwhile
            }
            // Beside a setting for new keys the caller needs one that says it has none.
            $beside = DB::table(Tables::CALLER_COLUMN)->where('who', Subject::NEW_KEYS)->where('place', hash('sha256', $place))->exists();
            $ended = DB::table(Tables::CALLER_COLUMN)->whereIn('id', array_keys($rows));
            $beside ? $ended->update(['gets' => CallerColumns::GENERAL, 'via' => null, 'updated_at' => now()]) : $ended->delete();
            foreach ($rows as $who) {
                $out[$who][] = $place;
            }
        }

        return $out;
    }

    /**
     * Makes what follow() stored count, and records it: one change for each caller setting, that is taken back alone.
     *
     * @param array{covered:array<string,list<string>>,ended:array<string,list<string>>} $what
     * @param bool $scan whether a scan found out that columns are not personal; a person's decision speaks for itself
     */
    public static function tell(array $what, bool $scan = false): void
    {
        if ($what['covered'] === [] && $what['ended'] === []) {
            return;
        }
        Settings::flush();
        PolicyVersion::bump();
        CallerColumns::forget();
        try {
            $rules = AccessRules::stored();
            $reach = new Reach();
            $callers = CallerList::all($reach);
            foreach ($what['covered'] as $who => $places) {
                foreach (array_chunk($places, self::MOST_TOLD) as $some) {
                    self::tellCovered((string)$who, $some, $rules, $reach, $callers);
                }
            }
            foreach ($scan ? $what['ended'] : [] as $who => $places) {
                self::tellEnded((string)$who, $places, $rules, $reach, $callers);
            }
        } catch (\Throwable $e) {
            Log::warning('df-masking: columns covered later could not be recorded: ' . $e->getMessage());
        }
    }

    private static function tellCovered(string $who, array $places, AccessRules $rules, Reach $reach, array $callers): void
    {
        [$had, $back] = [clone $rules, clone $rules];
        foreach ($places as $place) {
            unset($had->columns[$who][$place]);
            // Settled as stored: nothing covers it again but somebody who wants it.
            $back->columns[$who][$place] = CallerColumns::row(CallerColumns::REAL);
        }
        $moved = [];
        foreach (CallersHandler::moved($had, $rules, $callers, $reach) as $one) {
            $moved[] = [$one['caller'], array_map(static fn (array $c): string => "{$c['service']}.{$c['table']}.{$c['column']}", $one['columns'])];
        }
        self::record($who, $moved, array_map($reach->id(...), $places), $reach, Origin::OTHERS_COVERED, CallerPlan::REAL, CallerPlan::MASKED,
            static fn (string $columns, bool $one): string => "now gets $columns masked, as all other personal columns are covered", Undo::ofRules($back, $rules));
    }

    private static function tellEnded(string $who, array $places, AccessRules $rules, Reach $reach, array $callers): void
    {
        $reach->load($places);
        $places = array_values(array_filter($places, static fn (string $place): bool => $reach->column($place) !== null));
        if ($places === []) {
            return; // they are gone
        }
        $gets = new Gets($rules, $reach);
        $ids = array_map($reach->id(...), $places);
        $concerned = array_filter($callers, static fn (array $c): bool => $c['subject']->key() === $who
            || ($c['subject']->ai && $c['subject']->behind()->key() === $who && $gets->general($c['subject'], null)));
        self::record($who, array_map(static fn (array $c): array => [$c, $ids], array_values($concerned)), $ids, $reach, Origin::SCAN, CallerPlan::MASKED, CallerPlan::REAL,
            static fn (string $columns, bool $one): string => "gets $columns as stored again, as " . ($one ? 'it is' : 'they are') . ' not personal', []);
    }

    /**
     * @param list<array{0:array,1:list<string>}> $moved callers with their columns
     * @param list<string> $ids all columns, for a role nobody has
     */
    private static function record(string $who, array $moved, array $ids, Reach $reach, string $origin, string $from, string $to, \Closure $says, array $undo): void
    {
        if ($moved === []) {
            $subject = Subject::fromKey($who);
            $name = (string)$reach->roleName((int)$subject?->roleId);
            $moved = [[['kind' => 'role', 'id' => $who, 'name' => $subject?->ai ? "AI with the role $name" : $name], $ids]];
        }
        $record = "$who $ids[0]";
        if (strlen($record) > self::RECORD_LENGTH) {
            $record = $who . ' ' . hash('sha256', $record);
        }
        $about = ['origin' => $origin, 'trace' => TraceId::get(), 'action' => 'columns-' . bin2hex(random_bytes(8)), 'record' => $record];
        // While something else is taken back this is no part of it.
        $note = Undo::note($undo);
        $lines = [];
        foreach ($moved as [$caller, $columns]) {
            $one = count($columns) === 1;
            Activity::log('access', $caller['name'] . ' ' . $says(CallersHandler::names($columns), $one), $one ? $columns[0] : null,
                ['kind' => $caller['kind'], 'id' => $caller['id'], 'values' => $to, 'count' => count($columns), 'columns' => ColumnHandler::listed($columns)]
                + $about + array_diff_key($note->meta(), ['undoes' => 1, 'undoes_with' => 1, Undo::WHY => 1]), Activity::SYSTEM);
            foreach ($columns as $column) {
                $lines[] = [$caller['kind'] . ':' . $caller['id'] . ' ' . $column, ['caller' => $caller['name'], 'column' => $column]];
            }
        }
        self::toChangeLog($record, count($ids) === 1 ? $ids[0] : 'Data masking', $lines, $about, $from, $to);
    }

    /** Whether the change log of the server takes these changes; without, only the activity log has them. */
    public static function isRecorded(): bool
    {
        return method_exists(self::CHANGE_LOG, 'by') && method_exists(self::CHANGE_LOG, 'add') && method_exists(self::FIELDS, 'row')
            && method_exists(app(), 'runningInConsole') && call_user_func([self::CHANGE_LOG, 'enabled']);
    }

    /** @param list<array{0:string,1:array{caller:string,column:string}}> $lines */
    private static function toChangeLog(string $record, string $name, array $lines, array $about, string $from, string $to): void
    {
        if (!self::isRecorded()) {
            return;
        }
        $rows = array_map(static fn (array $l): ?array => call_user_func([self::FIELDS, 'row'], 'caller_column', $l[0], $l[1] + ['values' => $from], $l[1] + ['values' => $to]), $lines);
        $who = ['id' => null, 'name' => null, 'via' => $about['origin'] === Origin::SCAN ? Origin::SCAN : null, 'origin' => $about['origin'], 'note' => null, 'action' => $about['action'], 'undoes' => null];
        call_user_func([self::CHANGE_LOG, 'by'], $who, static function () use ($record, $name, $rows): void {
            call_user_func([self::CHANGE_LOG, 'add'], 'masking', $record, $name, 'changed', array_values(array_filter($rows)));
        });
    }
}
