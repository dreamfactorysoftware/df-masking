<?php

namespace DreamFactory\Core\Masking\Callers;

use DreamFactory\Core\Masking\Resources\Handlers\CallersHandler;
use DreamFactory\Core\Masking\Support\AccessRules;
use DreamFactory\Core\Masking\Support\Activity;
use DreamFactory\Core\Masking\Support\Caller;
use DreamFactory\Core\Masking\Support\License;
use DreamFactory\Core\Masking\Support\Origin;
use DreamFactory\Core\Masking\Support\RoleEnforcement;
use DreamFactory\Core\Masking\Support\Settings;
use DreamFactory\Core\Masking\Support\Subject;
use DreamFactory\Core\Masking\Support\Undo;
use DreamFactory\Core\Models\App;
use DreamFactory\Core\Models\Service;
use Illuminate\Contracts\Events\Dispatcher;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Schema;

/**
 * What new keys and AI signed in as an administrator get, before anybody has said so.
 *
 * An instance that has no keys, scripts and MCP servers of its own starts with both masked, from its
 * first use on (ensure()): before the first key, script or MCP server is made, and before anything was
 * scanned. Nothing that works today is concerned. Where that did not happen the first scan does it
 * (start()). Everybody else keeps what they get and is asked once, with masked suggested for both.
 */
final class FirstDefaults
{
    /** Records what this sets (package df-system). */
    private const CHANGE_LOG = 'DreamFactory\\Core\\System\\Components\\ChangeLog';
    private const WATCHES = 'DreamFactory\\Core\\System\\Components\\ChangeLogWatches';

    /** Kinds of services that call APIs on their own. */
    private const CALLING = ['mcp', 'php', 'python', 'python3', 'nodejs', 'v8js'];

    private static bool $running = false;

    private function __construct()
    {
    }

    /** ensure() before the first key, script or MCP server of an instance is stored. */
    public static function register(Dispatcher $events): void
    {
        $events->listen('eloquent.creating: ' . App::class, static function (App $app): void {
            if ($app->role_id !== null || $app->created_by_id !== null || Caller::current()->userId() !== null) {
                self::ensure();
            }
        });
        $events->listen('eloquent.creating: ' . Service::class, static function (Service $service): void {
            if (in_array($service->type, self::CALLING, true)) {
                self::ensure();
            }
        });
    }

    /**
     * Has a new instance start with new keys and AI signed in as an administrator masked. Does nothing where somebody
     * chose already, where anything calls an API, or below Gold. For the first use, and cheap ever after.
     *
     * @return bool true when this call set them
     */
    public static function ensure(): bool
    {
        if (self::$running) {
            return false;
        }
        self::$running = true;
        try {
            if (Settings::has(Settings::MODE) || Settings::has(Settings::DEFAULTS_ANSWERED) || Settings::has(Settings::FIRST_SCAN_AT)
                || !License::isGold() || !RoleEnforcement::storesCallers() || !self::isNew()) {
                return false;
            }
            $set = static fn (): bool => Settings::isUntouched()
                && self::set('New keys and AI signed in as an administrator get masked values from the start', Activity::SYSTEM, null);

            return self::recorded($set);
        } catch (\Throwable $e) {
            Log::warning('df-masking: what new keys get could not be set: ' . $e->getMessage());

            return false;
        } finally {
            self::$running = false;
        }
    }

    /** Runs $set once at a time, as a change nobody made by hand. */
    private static function recorded(\Closure $set): bool
    {
        $done = false;
        $isRecorded = method_exists(self::CHANGE_LOG, 'by') && method_exists(self::WATCHES, 'masking') && method_exists(app(), 'runningInConsole');
        $do = static function () use ($set, $isRecorded, &$done): void {
            if ($isRecorded) {
                call_user_func([self::WATCHES, 'masking']);
            }
            $done = $set();
        };
        $all = static function () use ($do, $isRecorded): void {
            $isRecorded
                ? call_user_func([self::CHANGE_LOG, 'by'], ['id' => null, 'name' => null, 'via' => Origin::SETUP, 'origin' => Origin::SETUP, 'note' => null, 'action' => null], $do)
                : $do();
        };
        try {
            $lock = Cache::lock('df-masking:first-scan', 15);
        } catch (\Throwable $e) {
            $lock = null; // a store without locks
        }
        $lock === null ? $all() : $lock->block(5, $all);

        return $done;
    }

    /**
     * The question about both, for GET callers and the overview. `ask`: a scan has been made, nobody
     * has answered, and at least one of them gets real values.
     *
     * @return array{ask:bool,new_keys:string,agent_as_admin:string,suggested:array{new_keys:string,agent_as_admin:string}}
     */
    public static function question(?AccessRules $rules = null): array
    {
        try {
            $rules ??= RoleEnforcement::storesCallers() ? AccessRules::stored() : null;
        } catch (\Throwable $e) {
            $rules = null;
        }
        if ($rules === null) { // not set up
            return ['ask' => false, 'new_keys' => CallerPlan::REAL, 'agent_as_admin' => CallerPlan::REAL, 'suggested' => ['new_keys' => CallerPlan::MASKED, 'agent_as_admin' => CallerPlan::MASKED]];
        }
        $newKeys = $rules->mode === 'on' ? CallerPlan::MASKED : CallerPlan::REAL;
        $ai = CallerPlan::profile($rules, Subject::admin(null, true)) === CallerPlan::MASKED ? CallerPlan::MASKED : CallerPlan::REAL;

        return [
            'ask' => Settings::has(Settings::FIRST_SCAN_AT) && Settings::get(Settings::DEFAULTS_ANSWERED) !== true
                && ($newKeys === CallerPlan::REAL || $ai === CallerPlan::REAL),
            'new_keys' => $newKeys,
            'agent_as_admin' => $ai,
            'suggested' => ['new_keys' => CallerPlan::MASKED, 'agent_as_admin' => CallerPlan::MASKED],
        ];
    }

    /** Does a PATCH of callers answer it? By saying so, or by deciding about one of the two; taking a change back does not. */
    public static function answers(array $payload, array $changes): bool
    {
        return ($payload['defaults_answered'] ?? false) === true || (isset($payload['new_keys']) && !isset($payload['restore']))
            || array_filter($changes, static fn (array $c): bool => $c['caller']['kind'] === CallerList::AI_ADMIN && $c['values'] !== null) !== [];
    }

    public static function answered(): void
    {
        if (Settings::get(Settings::DEFAULTS_ANSWERED) !== true) {
            Settings::set(Settings::DEFAULTS_ANSWERED, true);
        }
    }

    /** After the first scan, before anybody chose a mode: true when this is a new instance and both are masked now. */
    public static function start(string $actor, ?int $actorId): bool
    {
        try {
            return self::set('New keys and AI signed in as an administrator get masked values after the first scan', $actor, $actorId);
        } catch (\Throwable $e) {
            Log::warning('df-masking: new keys and AI signed in as an administrator could not be set to masked: ' . $e->getMessage());

            return false;
        }
    }

    private static function set(string $text, string $actor, ?int $actorId): bool
    {
        $rules = self::ofNewInstance();
        if ($rules === null) {
            return false;
        }
        $before = AccessRules::stored();
        CallersHandler::write($before, $rules);
        self::answered();
        Activity::log('mode', $text, null, ['from' => 'off', 'to' => $rules->mode] + ($actor === Activity::SYSTEM ? ['origin' => Origin::SETUP] : []) + Undo::note(Undo::ofRules($before, $rules))->meta(), $actor, $actorId);

        return true;
    }

    /** The settings such a new instance starts with; null when this is none, or it cannot be told. */
    private static function ofNewInstance(): ?AccessRules
    {
        if (!RoleEnforcement::storesCallers() || !self::isNew()) {
            return null;
        }
        $callers = CallerList::all(new Reach());
        $ai = array_values(array_filter($callers, static fn (array $c): bool => $c['kind'] === CallerList::AI_ADMIN));

        return CallerPlan::make(
            AccessRules::stored(),
            $callers,
            [['caller' => $ai[0], 'values' => CallerPlan::MASKED, 'except_restricted' => false]],
            CallerPlan::MASKED
        );
    }

    private static function isNew(): bool
    {
        foreach (['app', 'service', 'user', 'role'] as $table) {
            if (!Schema::hasTable($table)) {
                return false;
            }
        }
        // The apps DreamFactory comes with have neither a role nor a maker.
        if (DB::table('app')->where(static fn ($q) => $q->whereNotNull('role_id')->orWhereNotNull('created_by_id'))->exists()) {
            return false;
        }
        if (Schema::hasTable('user_to_app_to_role') && DB::table('user_to_app_to_role')->exists()) {
            return false;
        }
        // Scripts, agents, and tasks that call an API on their own.
        foreach (['event_script', 'agents', 'scheduler_tasks'] as $table) {
            if (Schema::hasTable($table) && DB::table($table)->exists()) {
                return false;
            }
        }

        return !DB::table('service')->whereIn('type', self::CALLING)->exists();
    }
}
