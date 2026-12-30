<?php

namespace DreamFactory\Core\Masking\Support;

use Illuminate\Support\Facades\Schema;

/**
 * System database table names owned by df-masking. Every dm_* table is created by
 * database/migrations/2026_10_29_000001_create_dm_tables.php, except dm_baseline
 * (database/migrations/2026_10_29_000100_create_dm_baseline_table.php);
 * 2026_10_29_000003_dm_exact_names_and_scan_failures.php makes dm_column names compare exactly
 * and adds dm_scan.failed_services.
 *
 * No table ever holds a raw data value: only column metadata, verdicts, evidence
 * text, already-masked examples and settings.
 */
final class Tables
{
    public const SETTING = 'dm_setting';
    public const COLUMN = 'dm_column';
    public const MASK_FORMAT = 'dm_mask_format';
    public const RULE = 'dm_rule';
    public const ADMIN_GRANT = 'dm_admin_grant';
    public const ROLE_ACCESS = 'dm_role_access';
    public const ACTIVITY = 'dm_activity';
    public const SCAN = 'dm_scan';
    public const BASELINE = 'dm_baseline';
    /** Of the migration 2026_12_28_000001. */
    public const CALLER_COLUMN = 'dm_caller_column';
    /** Of the migration 2026_12_29_000001: real values for some hours. */
    public const CALLER_HOURS = 'dm_caller_hours';
    /** Of the migration 2026_12_29_000002: who decides, what they were asked and what they said. */
    public const DECIDER = 'dm_decider';
    public const QUESTION = 'dm_question';
    public const QUESTION_LINK = 'dm_question_link';
    public const YES = 'dm_yes';

    /** Every table created by the main migration, in creation order. */
    public const MAIN = [
        self::SETTING,
        self::COLUMN,
        self::MASK_FORMAT,
        self::RULE,
        self::ADMIN_GRANT,
        self::ROLE_ACCESS,
        self::ACTIVITY,
        self::SCAN,
    ];

    /** Whether the tables about decisions are there, and those of the people in df-system. */
    public static function haveDecisions(): bool
    {
        foreach ([self::DECIDER, self::QUESTION, self::QUESTION_LINK, self::YES, 'system_contact'] as $table) {
            if (!Schema::hasTable($table)) {
                return false;
            }
        }

        return true;
    }

    private function __construct()
    {
    }
}
