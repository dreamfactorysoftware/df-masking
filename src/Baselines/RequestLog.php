<?php

namespace DreamFactory\Core\Masking\Baselines;

use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;

/**
 * DreamFactory's request log (package df-agents, table agent_activity_ledger) as the check on
 * logged reads needs it: whether calls are written down now, since when, for how long, and
 * whether something on this instance reads databases without an API call, which that log does
 * not have.
 *
 * Only times and counts are read. The other package is not required: its table, its recorder and
 * its configuration are looked for by name.
 */
final class RequestLog
{
    public const TABLE = 'agent_activity_ledger';

    /** What the log itself counts as a read of personal data; not there in its older versions. */
    private const READS = 'DreamFactory\\Core\\Agents\\Support\\Reads';

    /** The one answer to since when what is recorded; not there in its older versions. */
    private const SINCE = 'DreamFactory\\Core\\Agents\\Support\\RecordedSince';

    /** The recorder in the df.api middleware group, by alias or by class. */
    private const RECORDER = ['df.activity_ledger', 'DreamFactory\\Core\\Agents\\Http\\Middleware\\ActivityLedger'];

    private const ACCESS_USAGE = 'access_usage';

    /** A call may be in the one record a moment before it is in the other. */
    private const SLACK_SECONDS = 120;

    private function __construct()
    {
    }

    /**
     * Null when the instance has no such log or nothing writes to it.
     *
     * @param list<string> $databases names of the covered services
     * @return array{since:?int,last:?int,days:int,stopped:bool,inside:int}|null
     *         since/last: oldest and newest call it holds (null = none yet); days: how long a call
     *         is kept (0 = without end); stopped: a database was called after the newest entry;
     *         inside: active scripts, scheduled tasks and built API endpoints, which can read
     *         databases from inside the server
     */
    public static function capture(array $databases): ?array
    {
        if (!self::recording() || !Schema::hasTable(self::TABLE)) {
            return null;
        }
        // Rows are only ever appended, so the ends of the id order are the oldest and the newest.
        $since = Time::ts(DB::table(self::TABLE)->orderBy('id')->value('occurred_at'));
        $last = Time::ts(DB::table(self::TABLE)->orderByDesc('id')->value('occurred_at'));

        return [
            'since' => $since,
            'last' => $last,
            'days' => max(0, (int)config('df-agents.ledger.retention_days', 90)),
            'stopped' => self::stopped($databases, $last),
            'inside' => self::inside(),
        ];
    }

    /**
     * The class that says which calls are reads, of personal data and of a single column: every number
     * given here about reads is counted with it, so that the list system/request_log gives for the same
     * filter has as many calls. Null where the log does not note what answers held.
     *
     * @return class-string|null
     */
    public static function reads(): ?string
    {
        return class_exists(self::READS) && (self::READS)::available() ? self::READS : null;
    }

    /**
     * When each kind of record begins: calls that were answered, calls that were refused, and what
     * answers held. Earlier ones are missing or incomplete, whatever period is asked for. The request log says it
     * itself (RecordedSince), so that every page has the same times; the rest is for its older versions.
     *
     * @return array{calls:?string,refused:?string,fields:?string}
     */
    public static function starts(): array
    {
        $out = ['calls' => null, 'refused' => null, 'fields' => null];
        if (class_exists(self::SINCE)) {
            $since = call_user_func([self::SINCE, 'all']);
            $out = ['calls' => $since['calls'], 'refused' => $since['refused'], 'fields' => $since['columns']];

            return array_map(static fn (?string $at): ?string => Time::iso(Time::ts($at)), $out);
        }
        if (!Schema::hasTable(self::TABLE)) {
            return $out;
        }
        $first = static fn (int $after): ?string => DB::table(self::TABLE)->where('id', '>', $after)->orderBy('id')->value('occurred_at');
        $out['calls'] = $first(0);
        if (Schema::hasColumn(self::TABLE, 'outcome')) {
            // Entries without an outcome were written before refused calls were noted.
            $old = DB::table(self::TABLE)->whereNull('outcome')->max('id');
            $out['refused'] = $old === null ? $out['calls'] : $first((int)$old);
        }
        $reads = self::reads();
        $out['fields'] = $reads === null ? null : $reads::notedSince();

        return array_map(static fn (?string $at): ?string => Time::iso(Time::ts($at)), $out);
    }

    /**
     * The parameters of system/request_log that list exactly the reads counted from one time to another.
     *
     * @return array<string,string|int|bool>
     */
    public static function filter(int $from, int $until, array $more = []): array
    {
        return $more + ['outcome' => 'ok', 'console' => false, 'since' => gmdate('Y-m-d H:i:s', $from), 'until' => gmdate('Y-m-d H:i:s', $until)];
    }

    /** Whether calls are written down now. */
    public static function recording(): bool
    {
        if (!app()->bound('router')) {
            return false;
        }
        $group = app('router')->getMiddlewareGroups()['df.api'] ?? [];

        return array_intersect(self::RECORDER, (array)$group) !== [];
    }

    /** DreamFactory notes the last use of keys, roles and users on its own; a newer one is missing in the log. */
    private static function stopped(array $databases, ?int $last): bool
    {
        if ($databases === [] || !Schema::hasTable(self::ACCESS_USAGE)) {
            return false;
        }
        $used = Time::ts(DB::table(self::ACCESS_USAGE)
            ->whereIn('last_service', array_map('strtolower', $databases))
            ->max('last_used_at'));

        return $used !== null && $used > ($last ?? 0) + self::SLACK_SECONDS;
    }

    private static function inside(): int
    {
        $count = 0;
        foreach (['event_script', 'scheduler_tasks', 'api_builder_endpoint'] as $table) {
            if (Schema::hasTable($table)) {
                $count += DB::table($table)->where('is_active', true)->count();
            }
        }
        if (Schema::hasTable('script_config')) {
            $count += DB::table('script_config as c')
                ->join('service as s', 's.id', '=', 'c.service_id')
                ->where('s.is_active', true)
                ->count();
        }

        return $count;
    }
}
