<?php

namespace DreamFactory\Core\Masking\Support;

use Illuminate\Support\Facades\DB;

/**
 * The stored settings that decide who gets masked values, as one value: read fresh from the
 * database, or changed in memory to ask EffectiveValues what a change would do.
 */
final class AccessRules
{
    public const NO_ROLE = [
        'enabled' => false, 'scope' => 'except_restricted', 'enforce' => false, 'enforce_ai' => false, 'apply_always' => false,
        'set_by_turn_on' => false, 'scope_before' => null,
    ];

    /**
     * @param array<int,array> $roles role id => row, as NO_ROLE
     * @param array<int,int|null> $grants administrators with a grant that has not ended => its end
     * @param array<string,array<string,array{gets:string,class:?string,format?:string}>> $columns CallerColumns::all()
     */
    public function __construct(
        public string $mode,
        public string $ai,
        public string $adminsMode,
        public bool $adminsMasked,
        public bool $aiAdminsMasked,
        public array $roles,
        public array $grants,
        public array $columns = [],
    ) {
    }

    public static function stored(): self
    {
        $grants = [];
        foreach (DB::table(Tables::ADMIN_GRANT)->get(['admin_id', 'expires_at']) as $row) {
            $ends = $row->expires_at === null ? null : (Time::ts($row->expires_at) ?? 0);
            if ($ends === null || $ends > time()) {
                $grants[(int)$row->admin_id] = $ends;
            }
        }

        return new self(
            Settings::mode(),
            Settings::ai(),
            Settings::adminsMode(),
            Settings::adminsMasked(),
            Settings::aiAdminsMasked(),
            self::storedRoles(),
            $grants,
            CallerColumns::all()
        );
    }

    /**
     * The same once a person said that these columns are not personal: what was held until then is not held any more
     * (CallerColumns::withoutNeed()).
     *
     * @param list<string> $places
     */
    public function decidedNotPersonal(array $places): self
    {
        $out = clone $this;
        $places = array_flip($places);
        foreach ($out->columns as $who => $rows) {
            $out->columns[$who] = array_filter($rows, static fn (array $row, string $place): bool => !isset($places[$place])
                || CallerColumns::isNothing($row) || !in_array($row['gets'], [CallerColumns::HELD, CallerColumns::GENERAL], true), ARRAY_FILTER_USE_BOTH);
        }

        return $out;
    }

    /** @return array<int,array> */
    public static function storedRoles(): array
    {
        $out = [];
        foreach (DB::table(Tables::ROLE_ACCESS)->get(RoleEnforcement::columns()) as $row) {
            $before = $row->{RoleEnforcement::BEFORE_COLUMN} ?? null;
            $out[(int)$row->role_id] = [
                'enabled' => (bool)$row->enabled,
                'scope' => $row->scope === 'all' ? 'all' : 'except_restricted',
                'enforce' => (bool)($row->{RoleEnforcement::COLUMN} ?? false),
                'enforce_ai' => (bool)($row->{RoleEnforcement::AI_COLUMN} ?? false),
                'apply_always' => (bool)($row->{RoleEnforcement::ALWAYS_COLUMN} ?? false),
                'set_by_turn_on' => (bool)($row->{RoleEnforcement::TURN_ON_COLUMN} ?? false),
                'scope_before' => in_array($before, Access::SCOPES, true) ? $before : null,
            ];
        }

        return $out;
    }

    /** @return array the row of a role, or that of a role without settings */
    public function role(int $id): array
    {
        return $this->roles[$id] ?? self::NO_ROLE;
    }

    /** Whether somebody is masked in every mode, as Settings::anyoneMaskedAlways() says it of the stored settings. */
    public function maskAnyoneAlways(): bool
    {
        if ($this->adminsMasked || $this->aiAdminsMasked) {
            return true;
        }
        foreach ($this->roles as $row) {
            if ($row['enforce'] || $row['enforce_ai'] || $row['apply_always']) {
                return true;
            }
        }
        foreach ($this->columns as $columns) {
            if (CallerColumns::anyCovers($columns)) {
                return true;
            }
        }

        return false;
    }
}
