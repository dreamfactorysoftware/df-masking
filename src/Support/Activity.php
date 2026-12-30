<?php

namespace DreamFactory\Core\Masking\Support;

use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;

/**
 * The masking activity log (dm_activity), shown on the admin UI's Activity tab and exported by
 * the Compliance baseline evidence report.
 *
 * Text style follows the UI ("Masking set to On", "Kept masked as Username",
 * "Blocked an attempt to change access"). Callers MUST NOT put data values into text, target or
 * meta: only column/table/service names, class ids, counts and people's display names.
 *
 * log() never throws: a failure to record activity is reported to the application log and the
 * request carries on.
 */
final class Activity
{
    public const KINDS = ['mode', 'decision', 'access', 'scan', 'blocked', 'rule', 'baseline', 'preview'];

    /** Actor label for automatic changes (scans, first-scan mode switch, expiry). */
    public const SYSTEM = 'System';

    /** Actor label for changes made with `php artisan df:masking`. */
    public const CONSOLE = 'Command line';

    private const THROTTLE_PREFIX = 'df-masking:throttle:';

    /** One in N writes also prunes rows older than the retention window. */
    private const PRUNE_LOTTERY = 200;

    /** Who answered, while by() runs. */
    private static ?string $by = null;

    /** The administrator who acts for them, when one does. */
    private static ?int $byId = null;

    private function __construct()
    {
    }

    /**
     * Runs $do; what it changes is logged in the name of somebody without an account (origin `answer`).
     *
     * @template T
     * @param \Closure():T $do
     * @param int|null $id the account of an administrator who writes this down or puts it live; also for by() with the
     *                     same name within $do
     * @return T
     */
    public static function by(string $name, \Closure $do, ?int $id = null): mixed
    {
        [$before, $beforeId] = [self::$by, self::$byId];
        self::$byId = $id ?? ($name === $before ? $beforeId : null);
        self::$by = $name;
        try {
            return $do();
        } finally {
            [self::$by, self::$byId] = [$before, $beforeId];
        }
    }

    /** The name by() was given, null outside of it. */
    public static function byName(): ?string
    {
        return self::$by;
    }

    /**
     * @param string      $kind   one of KINDS
     * @param string      $text   human sentence, max 500 chars (longer is truncated)
     * @param string|null $target "service.table.column", a pattern, a baseline id, ...
     * @param array       $meta   small JSON-able context; never values
     * @param string|null $actor  null => Caller::current()->label()
     * @param int|null    $actorId user id that goes with a given $actor; null => the caller's
     */
    public static function log(string $kind, string $text, ?string $target = null, array $meta = [], ?string $actor = null, ?int $actorId = null): void
    {
        try {
            if (!in_array($kind, self::KINDS, true)) {
                throw new \InvalidArgumentException("Unknown activity kind '$kind'.");
            }
            if ($actor === null && self::$by !== null) {
                $actor = self::$by;
                $actorId = self::$byId;
            } elseif ($actor === null) {
                $caller = Caller::current();
                $actor = $caller->label();
                $actorId = $caller->userId();
            } elseif ($actor === self::SYSTEM || $actor === self::CONSOLE) {
                $actorId = null;
            } elseif ($actorId === null) {
                $actorId = Caller::current()->userId();
            }

            $meta += Origin::meta($meta, $kind);
            DB::table(Tables::ACTIVITY)->insert([
                'created_at' => now(),
                'actor' => self::clip($actor, 255),
                'actor_id' => $actorId,
                'kind' => $kind,
                'text' => self::clip($text, 500),
                'target' => $target === null ? null : self::clip($target, 255),
                'meta' => empty($meta) ? null : json_encode($meta, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_PARTIAL_OUTPUT_ON_ERROR),
            ]);

            if (random_int(1, self::PRUNE_LOTTERY) === 1) {
                self::prune();
            }
        } catch (\Throwable $e) {
            try {
                Log::warning('df-masking: could not record activity (' . $kind . '): ' . $e->getMessage());
            } catch (\Throwable $ignored) {
            }
        }
    }

    /**
     * Logs at most once per $seconds for the same $key (e.g. one "would mask" row per caller and
     * table per hour). The key is hashed; it may contain names but never values.
     */
    public static function logThrottled(string $key, int $seconds, string $kind, string $text, ?string $target = null, array $meta = [], ?string $actor = null): void
    {
        try {
            if (!Cache::add(self::THROTTLE_PREFIX . sha1($key), 1, max(1, $seconds))) {
                return;
            }
        } catch (\Throwable $e) {
            // No cache: log anyway rather than lose the event.
        }
        self::log($kind, $text, $target, $meta, $actor);
    }

    /** Deletes rows older than config df-masking.activity_retention_days (default 400). */
    public static function prune(): int
    {
        try {
            $days = (int)config('df-masking.activity_retention_days', 400);
            if ($days <= 0) {
                return 0;
            }

            return DB::table(Tables::ACTIVITY)->where('created_at', '<', now()->subDays($days))->delete();
        } catch (\Throwable $e) {
            return 0;
        }
    }

    private static function clip(string $value, int $max): string
    {
        return mb_strlen($value) > $max ? mb_substr($value, 0, $max - 1) . '…' : $value;
    }
}
