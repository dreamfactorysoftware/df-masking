<?php

namespace DreamFactory\Core\Masking\Baselines;

/**
 * The shared check catalog every baseline's controls are built from.
 *
 * Each check evaluates one DreamFactory-owned control against live settings (Evaluator). Some
 * can be fixed by a baseline's Apply (Planner); others link to the admin UI page that fixes
 * them, or need a server setting / command the UI cannot change.
 */
final class Checks
{
    public const MASKING_MODE = 'masking.mode';
    public const MASKING_SCANNED = 'masking.scanned';
    public const MASKING_REVIEW = 'masking.review';
    public const MASKING_UNDECIDED = 'masking.undecided';
    public const MASKING_CLASSES = 'masking.classes';
    public const MASKING_FORMAT = 'masking.format';
    public const ACCESS_AI = 'access.ai';
    public const ACCESS_GRANT_EXPIRY = 'access.grant_expiry';
    public const ACCESS_ADMINS_ALL = 'access.admins_all';
    public const ACCESS_ROLES_RESTRICTED = 'access.roles_restricted';
    public const ACCESS_INACTIVE_ADMINS = 'access.inactive_admins';
    public const PLATFORM_HTTPS = 'platform.https';
    public const PLATFORM_DEBUG = 'platform.debug';
    public const PLATFORM_SESSION_TTL = 'platform.session_ttl';
    public const PLATFORM_CORS = 'platform.cors';
    public const PLATFORM_RATE_LIMIT = 'platform.rate_limit';
    public const PLATFORM_AUDIT = 'platform.audit';
    public const PLATFORM_ROOT_ADMIN = 'platform.root_admin';
    public const PLATFORM_OPEN_REGISTRATION = 'platform.open_registration';
    public const PLATFORM_LOG_RETENTION = 'platform.log_retention';
    public const PLATFORM_REQUEST_LOG_RETENTION = 'platform.request_log_retention';

    /** Control ids of hand-checked items start with this prefix ("manual.encryption_at_rest"). */
    public const MANUAL_PREFIX = 'manual.';

    /** Admin UI routes the `link` fixes point at. */
    public const ROUTE_DATA_MASKING = '/api-security/data-masking';
    /** The Data Masking page opens its Columns tab on a filter given as ?filter=review|clear|... */
    public const ROUTE_DATA_MASKING_REVIEW = '/api-security/data-masking?filter=review';
    public const ROUTE_DATA_MASKING_UNCHECKED = '/api-security/data-masking?filter=unchecked';
    public const ROUTE_DATA_MASKING_CLEAR = '/api-security/data-masking?filter=clear';
    public const ROUTE_DATA_MASKING_ACCESS = '/api-security/data-masking?tab=access';
    public const ROUTE_CORS = '/system-settings/config/cors';
    public const ROUTE_RATE_LIMITS = '/api-security/rate-limiting';
    public const ROUTE_LOGS = '/system-settings/logs';
    public const ROUTE_ADMINS = '/admin-settings/admins';

    /**
     * check id => [fix kind when failing, route|null, params it requires].
     * kind 'apply': the baseline's Apply fixes it; 'link': a UI page fixes it; 'none': a server
     * setting or command (the detail says which).
     */
    private const CATALOG = [
        self::MASKING_MODE => ['apply', null, ['min']],
        self::MASKING_SCANNED => ['link', self::ROUTE_DATA_MASKING, ['days']],
        self::MASKING_REVIEW => ['link', self::ROUTE_DATA_MASKING_REVIEW, []],
        self::MASKING_UNDECIDED => ['link', self::ROUTE_DATA_MASKING_UNCHECKED, []],
        self::MASKING_CLASSES => ['link', self::ROUTE_DATA_MASKING_CLEAR, []],
        self::MASKING_FORMAT => ['apply', null, []],
        self::ACCESS_AI => ['apply', null, []],
        self::ACCESS_GRANT_EXPIRY => ['apply', null, []],
        self::ACCESS_ADMINS_ALL => ['apply', null, []],
        self::ACCESS_ROLES_RESTRICTED => ['apply', null, []],
        self::ACCESS_INACTIVE_ADMINS => ['link', self::ROUTE_ADMINS, ['days']],
        self::PLATFORM_HTTPS => ['none', null, []],
        self::PLATFORM_DEBUG => ['none', null, []],
        self::PLATFORM_SESSION_TTL => ['none', null, ['max_minutes']],
        self::PLATFORM_CORS => ['link', self::ROUTE_CORS, []],
        self::PLATFORM_RATE_LIMIT => ['link', self::ROUTE_RATE_LIMITS, []],
        self::PLATFORM_AUDIT => ['link', self::ROUTE_LOGS, []],
        self::PLATFORM_ROOT_ADMIN => ['none', null, []],
        self::PLATFORM_OPEN_REGISTRATION => ['none', null, []],
        self::PLATFORM_LOG_RETENTION => ['none', null, ['min_days']],
        self::PLATFORM_REQUEST_LOG_RETENTION => ['none', null, ['min_days']],
    ];

    /**
     * Checks whose title says what callers get to see (masked or real values). The settings
     * behind them take effect with masking On; in Off and Preview every caller gets the stored
     * values, so these checks pass only in mode On. The value completes the detail sentence
     * then: "<what is prepared>, but new keys get real values: nothing is masked yet."
     *
     * Not listed: masking.mode looks at the mode itself, and the scan, review, "marked not
     * personal" and server checks are about facts that hold in every mode.
     */
    private const NEEDS_MASKING = [
        self::MASKING_FORMAT => 'The formats are prepared',
        self::ACCESS_AI => 'Masking for AI and MCP sessions is prepared',
        self::ACCESS_GRANT_EXPIRY => 'The time limit for grants is prepared',
        self::ACCESS_ADMINS_ALL => 'Masking for admins is prepared',
        self::ACCESS_ROLES_RESTRICTED => 'Masking for roles is prepared',
        self::PLATFORM_ROOT_ADMIN => 'A super admin is designated',
    ];

    /** The title of an open check: what is wrong. By check, then by code; '' for every other code. */
    private const OPEN_TITLES = [
        self::MASKING_MODE => [
            'not_scanned' => 'Databases have not been scanned',
            'partly_scanned' => 'Some databases have not been scanned',
            'nobody_yet' => 'New keys get real values',
            '' => 'Personal data is returned as real values',
        ],
        self::MASKING_SCANNED => ['stale' => 'The last scan of some databases is too old', 'unread' => 'Some databases could not be scanned', '' => 'Databases have not been scanned'],
        self::MASKING_REVIEW => ['not_scanned' => 'Databases have not been scanned', '' => 'Columns are waiting for review'],
        self::MASKING_UNDECIDED => [
            'not_scanned' => 'Databases have not been scanned',
            'no_reason' => 'Columns are marked not personal without a reason',
            '' => 'Columns nobody has confirmed as not personal',
        ],
        self::MASKING_CLASSES => ['not_scanned' => 'Databases have not been scanned', 'no_reason' => 'Columns are marked not personal without a reason', '' => 'Protected data is marked not personal'],
        self::MASKING_FORMAT => ['waits_for_masking' => 'Mask formats have no effect yet', '' => 'Mask formats show too much'],
        self::ACCESS_AI => ['nobody_yet' => 'New AI and MCP sessions get real values', '' => 'AI and MCP sessions get real values'],
        self::ACCESS_GRANT_EXPIRY => ['too_long' => 'Admin grants last too long', '' => 'Admins get real values without a time limit'],
        self::ACCESS_ADMINS_ALL => ['' => 'Admins get real values without a grant'],
        self::ACCESS_ROLES_RESTRICTED => ['nobody_yet' => 'New keys get restricted real values', '' => 'Roles get restricted real values'],
        self::ACCESS_INACTIVE_ADMINS => ['' => 'Unused admin accounts are still active'],
        self::PLATFORM_HTTPS => ['' => 'The API is not served over HTTPS'],
        self::PLATFORM_DEBUG => ['' => 'Debug mode is on'],
        self::PLATFORM_SESSION_TTL => ['never_expires' => 'Sessions can last forever', '' => 'Idle sessions stay signed in too long'],
        self::PLATFORM_CORS => ['' => 'CORS allows every origin'],
        self::PLATFORM_RATE_LIMIT => ['' => 'No API rate limits are active'],
        self::PLATFORM_AUDIT => [
            'request_log_short' => 'The log of reads is not kept long enough',
            'request_log_stopped' => 'The log of reads is missing calls',
            'request_log_empty' => 'The log of reads is empty',
            'request_log_inside' => 'Every call to the APIs is written down, what scripts read inside the server is not',
            '' => 'Reads are not logged for every database',
        ],
        self::PLATFORM_ROOT_ADMIN => ['waits_for_masking' => 'The super admin has nothing to approve yet', '' => 'There is no super admin'],
        self::PLATFORM_OPEN_REGISTRATION => ['' => 'Anybody can register as a user'],
        self::PLATFORM_LOG_RETENTION => ['' => 'Masking activity is deleted too early'],
        self::PLATFORM_REQUEST_LOG_RETENTION => ['' => 'The log of reads is not kept long enough'],
    ];

    private function __construct()
    {
    }

    /** What is wrong, as a title for a failing check. */
    public static function openTitle(string $id, string $code): ?string
    {
        return $code === 'unknown' ? 'Could not be checked' : self::OPEN_TITLES[$id][$code] ?? self::OPEN_TITLES[$id][''] ?? null;
    }

    /**
     * The ways to real values (Readers) an open check speaks about; none of them in use: its title
     * is the one of 'nobody_yet'.
     *
     * @return list<string>|null null: the title does not depend on it
     */
    public static function speaksOf(string $id): ?array
    {
        return match ($id) {
            self::MASKING_MODE => [Readers::KEY, Readers::AGENT, Readers::SIGNED_IN, Readers::ADMIN],
            self::ACCESS_AI => [Readers::AGENT],
            self::ACCESS_ROLES_RESTRICTED => [Readers::KEY, Readers::AGENT, Readers::SIGNED_IN],
            default => null,
        };
    }

    /** What is prepared when only the masking mode keeps the check from passing; null: the mode does not matter. */
    public static function prepared(string $id): ?string
    {
        return self::NEEDS_MASKING[$id] ?? null;
    }

    /** @return string[] every check id */
    public static function ids(): array
    {
        return array_keys(self::CATALOG);
    }

    public static function exists(string $id): bool
    {
        return isset(self::CATALOG[$id]);
    }

    public static function isManual(string $controlId): bool
    {
        return str_starts_with($controlId, self::MANUAL_PREFIX);
    }

    /** @return array{kind:string,route:?string} the fix offered while the check fails */
    public static function fix(string $id): array
    {
        [$kind, $route] = self::CATALOG[$id] ?? ['none', null];

        return ['kind' => $kind, 'route' => $route];
    }

    /** @return string[] params a control using this check must define */
    public static function requiredParams(string $id): array
    {
        return self::CATALOG[$id][2] ?? [];
    }

    /** True when Apply can change the setting this check verifies. */
    public static function applyFixes(string $id): bool
    {
        return (self::CATALOG[$id][0] ?? null) === 'apply';
    }
}
