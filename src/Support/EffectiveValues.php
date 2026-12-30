<?php

namespace DreamFactory\Core\Masking\Support;

/**
 * Masked or real: the one place that decides what a caller gets. Enforcement, the list of callers,
 * the evidence report, the checks and the request attribute dm.fields all ask here.
 *
 * Two questions, in this order:
 *
 *  1. Does masking apply to the caller (applies())? For everybody in mode On. In Off and Preview
 *     only for a caller it is set for: administrators, AI sessions of administrators, a role, or
 *     the AI sessions of a role.
 *  2. If it applies, does the caller see the real values of a tier all the same (sees())?
 *     Administrators by their access or grant, roles by theirs, AI sessions when they get what the
 *     person or role behind them gets. A caller set to masked never does.
 *
 * Then single columns: a caller can have some otherwise than what 1 and 2 say (CallerColumns), masked
 * in every mode or real (column()). An AI session never gets a column the person or the role behind it
 * does not get, and has their real ones only where it gets what they get.
 *
 * What new keys and scripts get of a column (Subject::NEW_KEYS) counts for every role that has nothing of
 * its own for it; a role that existed before has, where it gets the column otherwise (ColumnPlan::newKeys()).
 *
 * A masked column has the format of its own or of its class, or one of this caller (formatOf()). An AI session never
 * gets a format that shows more than what is behind it gets.
 *
 * What is set for a caller as a whole in every mode only ever masks; real values are given by the
 * access settings and by single columns. A caller without a person and a role (a script, the scheduler) follows the mode.
 *
 * live() answers from the cached settings; without such a caller it does not even look who is
 * calling, and it makes no query of its own. with() answers for settings that are not stored (yet).
 */
final class EffectiveValues
{
    private static ?self $live = null;

    private function __construct(private readonly ?AccessRules $rules)
    {
    }

    public static function live(): self
    {
        return self::$live ??= new self(null);
    }

    public static function with(AccessRules $rules): self
    {
        return new self($rules);
    }

    /** 'off' | 'preview' | 'on' for the caller of the current request. */
    public static function mode(): string
    {
        $mode = Settings::mode();
        if ($mode === 'on' || !Settings::anyoneMaskedAlways()) {
            return $mode;
        }

        return self::live()->modeFor(Subject::of(Caller::current()));
    }

    public function modeFor(Subject $who): string
    {
        return $this->enforces($who) ? 'on' : $this->rules?->mode ?? Settings::mode();
    }

    /** Whether anything is masked for the caller now: everything (applies()) or single columns. */
    public function enforces(Subject $who): bool
    {
        return $this->applies($who) || $this->masksColumns($who);
    }

    public function applies(Subject $who): bool
    {
        if (($this->rules?->mode ?? Settings::mode()) === 'on') {
            return true;
        }
        if ($who->admin) {
            return $this->adminsMasked() || ($who->ai && $this->aiAdminsMasked());
        }

        return $who->roleId !== null
            && ($this->is('enforce', $who->roleId) || $this->is('apply_always', $who->roleId) || ($who->ai && $this->is('enforce_ai', $who->roleId)));
    }

    /** Set to masked for the caller itself, whatever the mode is and whatever access it has. */
    public function maskedAlways(Subject $who): bool
    {
        if ($who->admin) {
            return $who->ai && $this->aiAdminsMasked();
        }

        return $who->roleId !== null && ($this->is('enforce', $who->roleId) || ($who->ai && $this->is('enforce_ai', $who->roleId)));
    }

    /** Where masking applies: does the caller see the real values of a tier? (null: of no known tier) */
    public function sees(Subject $who, ?string $tier): bool
    {
        if ($who->ai) {
            if (($this->rules?->ai ?? Settings::ai()) !== 'same_as_admins') {
                return false;
            }
            if ($who->admin ? $this->aiAdminsMasked() : ($who->roleId !== null && $this->is('enforce_ai', $who->roleId))) {
                return false;
            }
        }
        if ($who->admin) {
            return $who->adminId !== null && $this->adminSees($who->adminId);
        }

        return $who->roleId !== null && $this->roleSees($who->roleId, $tier);
    }

    /** What the caller gets now, mode and all. */
    public function getsReal(Subject $who, ?string $tier): bool
    {
        return !$this->applies($who) || $this->sees($who, $tier);
    }

    /** Whether all of these tiers come as real values (true), none (false), or some (null). */
    public function getsAll(Subject $who, ?array $tiers = null): ?bool
    {
        $real = array_map(fn (string $tier): bool => $this->getsReal($who, $tier), $tiers ?? Catalog::tiers());

        return in_array(true, $real, true) ? (in_array(false, $real, true) ? null : true) : false;
    }

    /** Does the caller have columns of its own, or whoever is behind it? */
    public function hasColumns(Subject $who): bool
    {
        return $this->maskedColumns($who) !== null || ($who->ai && $this->maskedColumns($who->behind()) !== null);
    }

    /** Is some of them masked? */
    public function masksColumns(Subject $who): bool
    {
        return $this->maskedColumns($who) === true || ($who->ai && $this->maskedColumns($who->behind()) === true);
    }

    /**
     * Real (true) or masked for one column, with $general for what a caller gets in general.
     *
     * @param string $place CallerColumns::place()
     * @param \Closure(Subject):bool $general asked for the caller, or for whoever is behind it
     */
    public function column(Subject $who, string $place, \Closure $general): bool
    {
        if (!$this->hasColumns($who)) {
            return $general($who);
        }
        $own = self::set($this->columnsOf($who)[$place] ?? null);
        if (!$who->ai) {
            return $own === null ? $general($who) : $own === CallerColumns::REAL;
        }
        $behind = self::set($this->columnsOf($who->behind())[$place] ?? null);
        if (CallerColumns::covers($own) || CallerColumns::covers($behind)) {
            return false;
        }
        if ($own === CallerColumns::REAL) {
            return $behind === CallerColumns::REAL || $general($who->behind());
        }

        return ($behind === CallerColumns::REAL && $this->follows($who)) || $general($who);
    }

    /** What is set for a column; null where nothing is, or nothing but that. */
    private static function set(?array $row): ?string
    {
        $gets = $row['gets'] ?? null;

        return $gets === CallerColumns::GENERAL ? null : $gets;
    }

    /**
     * How a column is masked for the caller, one it gets masked: $general is the format it has for everybody.
     *
     * @param \Closure(string):bool|null $allowed whether the column can have a format; live ones have been checked
     */
    public function formatOf(Subject $who, string $place, string $general, ?string $tier, ?\Closure $allowed = null): string
    {
        $chosen = function (Subject $s) use ($place, $allowed): ?string {
            $row = $this->columnsOf($s)[$place] ?? null;
            $format = $row !== null && $row['gets'] === CallerColumns::MASKED ? $row['format'] ?? null : null;

            return $format === null || ($allowed !== null && !$allowed($format)) ? null : $format;
        };
        $own = $chosen($who);
        if (!$who->ai) {
            return $own ?? $general;
        }
        $behind = $chosen($who->behind());
        if ($own === null && $behind === null) {
            return $general;
        }
        $own ??= $this->follows($who) ? $behind : $general;

        return $behind === null && $this->getsColumn($who->behind(), $place, $tier) ? $own : ColumnFormats::lessOf($own, $behind ?? $general);
    }

    /** Whether a column that has no settled kind is held back for the caller, or for whoever is behind it. */
    public function holds(Subject $who, string $place): bool
    {
        foreach ($who->ai ? [$who, $who->behind()] : [$who] as $s) {
            if (($this->columnsOf($s)[$place]['gets'] ?? null) === CallerColumns::HELD) {
                return true;
            }
        }

        return false;
    }

    /** What the caller gets of one column now, mode and all. */
    public function getsColumn(Subject $who, string $place, ?string $tier): bool
    {
        return $this->column($who, $place, fn (Subject $s): bool => $this->getsReal($s, $tier));
    }

    /**
     * For enforcement: is a tier hidden from the caller? In Off and Preview, for a caller nothing is
     * masked for yet: would it be, in mode On?
     */
    public function hidesTier(Subject $who, ?string $tier): bool
    {
        return !($this->enforces($who) ? $this->getsReal($who, $tier) : $this->sees($who, $tier));
    }

    /** The same for one column. */
    public function hidesColumn(Subject $who, string $place, ?string $tier): bool
    {
        $enforces = $this->enforces($who);

        return !$this->column($who, $place, fn (Subject $s): bool => $enforces ? $this->getsReal($s, $tier) : $this->sees($s, $tier));
    }

    /**
     * Columns masked for the caller that are not sensitive for others, with how they are masked, and those held back
     * (`held` in the entry), sensitive for others or not.
     *
     * @return array<string,array> place => policy entry
     */
    public function addedColumns(Subject $who): array
    {
        $out = [];
        foreach ($this->hasColumns($who) ? [$who->behind(), $who] : [] as $s) {
            foreach ($this->columnsOf($s) as $place => $row) {
                // Held for the role: not more for its AI sessions, whatever is set for them.
                if (($row['entry'] ?? null) !== null && !isset($out[$place]['held'])) {
                    $out[$place] = $row['entry'];
                }
            }
        }

        return $out;
    }

    /** @return array<string,array{gets:string,class:?string,format?:?string}> place => what is set for the caller itself, or for new keys */
    public function columnsOf(Subject $who): array
    {
        $own = $this->storedFor((string)$who->key());

        return self::isLikeNew($who) ? $own + $this->storedFor(Subject::NEW_KEYS) : $own;
    }

    private function storedFor(string $key): array
    {
        return $this->rules !== null ? $this->rules->columns[$key] ?? [] : CallerColumns::of($key);
    }

    /** Whether the caller gets what new keys get, where nothing is set for it. AI sessions have it from the role behind them. */
    private static function isLikeNew(Subject $who): bool
    {
        return !$who->admin && !$who->ai && $who->roleId !== null;
    }

    /** null: no columns of its own; else whether some are masked. */
    private function maskedColumns(Subject $who): ?bool
    {
        $own = $this->maskedFor($who->key());
        $new = self::isLikeNew($who) ? $this->maskedFor(Subject::NEW_KEYS) : null;

        return $own === null && $new === null ? null : $own || $new;
    }

    private function maskedFor(?string $key): ?bool
    {
        if ($key === null) {
            return null;
        }
        if ($this->rules === null) {
            return Settings::callersWithColumns()[$key] ?? null;
        }
        $rows = $this->rules->columns[$key] ?? [];

        return $rows === [] ? null : CallerColumns::anyCovers($rows);
    }

    /** Does an AI session get what is behind it, where nothing else is set for it? */
    private function follows(Subject $who): bool
    {
        return ($this->rules?->ai ?? Settings::ai()) === 'same_as_admins'
            && !($who->admin ? $this->aiAdminsMasked() : $this->is('enforce_ai', (int)$who->roleId));
    }

    private function adminSees(int $adminId): bool
    {
        if ($this->rules === null) {
            return Access::adminSeesRealValues($adminId);
        }

        return $this->rules->adminsMode === 'all' || ($this->rules->adminsMode === 'selected' && array_key_exists($adminId, $this->rules->grants));
    }

    private function roleSees(int $roleId, ?string $tier): bool
    {
        $access = $this->rules?->role($roleId) ?? Access::roleAccess($roleId);

        return $access['enabled'] && !$this->is('enforce', $roleId) && ($access['scope'] === 'all' || $tier !== Catalog::TIER_RESTRICTED);
    }

    private function adminsMasked(): bool
    {
        return $this->rules?->adminsMasked ?? Settings::adminsMasked();
    }

    private function aiAdminsMasked(): bool
    {
        return $this->rules?->aiAdminsMasked ?? Settings::aiAdminsMasked();
    }

    /** One of the settings that mask a role in every mode; not known: it counts as set. */
    private function is(string $what, int $roleId): bool
    {
        if ($this->rules !== null) {
            return $this->rules->role($roleId)[$what];
        }
        $roles = Settings::maskedAlways()[$what];

        return $roles === null || in_array($roleId, $roles, true);
    }
}
