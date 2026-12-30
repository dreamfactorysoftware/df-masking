<?php

namespace DreamFactory\Core\Masking\Support;

use DreamFactory\Core\Utility\Session;
use DreamFactory\Core\Utility\TraceId;
use Illuminate\Support\Facades\DB;

/**
 * Which action a change belongs to and where it came from, for the activity log: `trace` names the request, `action` is
 * what the caller sent as the query parameter change_id with all requests of one action, `origin` one of interface, api,
 * command_line, scan, sample_data, answer, setup and others_covered. The same names as in system/change_log.
 */
final class Origin
{
    /** Query parameter of every write to system/*. */
    public const ACTION = 'change_id';

    public const INTERFACE = 'interface';
    public const API = 'api';
    public const COMMAND_LINE = 'command_line';
    public const SCAN = 'scan';
    /** Came with made-up records (MadeUpData). */
    public const SAMPLE = 'sample_data';
    /** The answer of somebody who decides about data, given through a link and without an account. */
    public const ANSWER = 'answer';

    /** What a new instance starts with (Callers\FirstDefaults). */
    public const SETUP = 'setup';

    /** The server covered a new personal column, as all others are covered for the caller (Callers\LaterColumns). */
    public const OTHERS_COVERED = 'others_covered';

    /** For tests: whether this is a command; null = look. */
    public static ?bool $console = null;

    /** The app whose key the admin interface sends. */
    private const CONSOLE_APP = 'admin';

    /**
     * What to add to the meta of an entry; nothing to those that data calls write, which change nothing.
     *
     * @param array $meta what it has so far
     * @return array{origin?:string,trace?:string,action?:string}
     */
    public static function meta(array $meta, string $kind): array
    {
        if (in_array($kind, ['preview', 'blocked'], true)) {
            return [];
        }
        if (self::$console ?? (method_exists(app(), 'runningInConsole') && app()->runningInConsole() && !app()->runningUnitTests())) {
            $byHand = ($meta['via'] ?? null) === 'cli' || !in_array($kind, ['scan', 'mode'], true);

            return ['origin' => $byHand ? self::COMMAND_LINE : self::SCAN, 'trace' => TraceId::get()];
        }
        $action = self::action();

        return ['origin' => match (Activity::byName()) {
            null => self::ofRequest(),
            MadeUpData::BY => self::SAMPLE,
            default => self::ANSWER,
        }, 'trace' => TraceId::get()] + ($action === null ? [] : ['action' => $action]);
    }

    public static function action(): ?string
    {
        $id = app()->bound('request') ? request()?->query(self::ACTION) : null;

        return is_string($id) && preg_match('/^[A-Za-z0-9._-]{8,64}$/D', $id) === 1 ? $id : null;
    }

    private static function ofRequest(): string
    {
        try {
            $app = Session::get('app.id');

            return $app && DB::table('app')->where('id', (int)$app)->value('name') === self::CONSOLE_APP ? self::INTERFACE : self::API;
        } catch (\Throwable $e) {
            return self::API;
        }
    }

    private function __construct()
    {
    }
}
