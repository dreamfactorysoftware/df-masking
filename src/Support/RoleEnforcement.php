<?php

namespace DreamFactory\Core\Masking\Support;

use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;

/**
 * The settings of dm_role_access that mask a role in every mode: `enforce` (the role), `enforce_ai`
 * (its AI sessions) and `apply_always` (masking applies as in mode On, with the access the role
 * has). Their role ids are part of the settings snapshot (Settings::load()), so a request reads
 * nothing extra. What they mean for a caller is decided in EffectiveValues.
 *
 * A role with `enforce` has no real-value access; AccessHandler refuses to store both.
 */
final class RoleEnforcement
{
    public const COLUMN = 'enforce';
    public const TURN_ON_COLUMN = 'set_by_turn_on';
    public const BEFORE_COLUMN = 'scope_before_turn_on';

    /** Of the migration 2026_12_27_000001. */
    public const AI_COLUMN = 'enforce_ai';
    public const ALWAYS_COLUMN = 'apply_always';

    private const COLUMNS = [self::COLUMN, self::TURN_ON_COLUMN, self::BEFORE_COLUMN];
    private const CALLER_COLUMNS = [self::AI_COLUMN, self::ALWAYS_COLUMN];

    private static bool $stored = false;
    private static bool $callers = false;

    private function __construct()
    {
    }

    /** 'off' | 'preview' | 'on' for the caller of the current request. */
    public static function mode(): string
    {
        return EffectiveValues::mode();
    }

    public static function modeFor(Caller $caller): string
    {
        return EffectiveValues::live()->modeFor(Subject::of($caller));
    }

    /** Is this role masked in every mode? False for callers without a role (administrators). */
    public static function appliesTo(?int $roleId): bool
    {
        if ($roleId === null) {
            return false;
        }
        $roles = Settings::enforcedRoles();

        return $roles === null || in_array($roleId, $roles, true);
    }

    /** True when the columns of the migration 2026_12_26_000001 exist. */
    public static function stored(): bool
    {
        if (!self::$stored) {
            // "no" is not remembered: the migration may run any time.
            self::$stored = Schema::hasColumns(Tables::ROLE_ACCESS, self::COLUMNS);
        }

        return self::$stored;
    }

    /** True when the columns of the migration 2026_12_27_000001 exist. */
    public static function storesCallers(): bool
    {
        if (!self::$callers) {
            self::$callers = Schema::hasColumns(Tables::ROLE_ACCESS, self::CALLER_COLUMNS);
        }

        return self::$callers;
    }

    /** Columns to read from dm_role_access, with the later ones where they exist. */
    public static function columns(): array
    {
        return array_merge(['role_id', 'enabled', 'scope'], self::stored() ? self::COLUMNS : [], self::storesCallers() ? self::CALLER_COLUMNS : []);
    }

    /**
     * The roles with each of these settings, from the database.
     *
     * @return array{enforce:int[],enforce_ai:int[],apply_always:int[]}
     */
    public static function read(): array
    {
        $out = [self::COLUMN => [], self::AI_COLUMN => [], self::ALWAYS_COLUMN => []];
        $columns = array_merge(self::stored() ? [self::COLUMN] : [], self::storesCallers() ? self::CALLER_COLUMNS : []);
        if ($columns === []) {
            return $out;
        }
        $rows = DB::table(Tables::ROLE_ACCESS)
            ->where(static function ($q) use ($columns): void {
                foreach ($columns as $column) {
                    $q->orWhere($column, true);
                }
            })
            ->orderBy('role_id')->get(['role_id', ...$columns]);
        foreach ($rows as $row) {
            foreach ($columns as $column) {
                if ($row->$column) {
                    $out[$column][] = (int)$row->role_id;
                }
            }
        }

        return $out;
    }

    /** Drops the memo (tests). */
    public static function forget(): void
    {
        self::$stored = self::$callers = false;
    }
}
