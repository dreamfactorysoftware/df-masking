<?php

namespace DreamFactory\Core\Masking\Callers;

use DreamFactory\Core\Exceptions\BadRequestException;
use DreamFactory\Core\Masking\Support\AccessRules;
use DreamFactory\Core\Masking\Support\EffectiveValues;
use DreamFactory\Core\Masking\Support\Subject;

/**
 * Works out the settings that make single callers masked or real while everybody else keeps what
 * they get now. Pure: takes the stored settings and the callers, returns new settings.
 *
 * Whom a change is about stands in `changes`; what the others got before is compared for each
 * switch (CallerList) with what they would get after, and where it differs their own setting is
 * written down. Two things follow by nature: masking a role masks its AI sessions, and masking the
 * administrators masks AI signed in as one, because an AI session never gets more than the person or
 * the role behind it. Real values for an agent whose role nobody else uses are given to the role.
 */
final class CallerPlan
{
    public const MASKED = 'masked';
    public const REAL = 'real';

    private const ALL = ['enabled' => true, 'scope' => 'all', 'enforce' => false, 'apply_always' => false, 'set_by_turn_on' => false, 'scope_before' => null];
    private const NONE = ['enabled' => false, 'enforce' => true, 'apply_always' => false, 'set_by_turn_on' => false, 'scope_before' => null];

    private function __construct()
    {
    }

    /**
     * @param list<array> $callers CallerList::all()
     * @param list<array{caller:array,values:string,except_restricted:bool}> $changes callers as a whole; single columns: ColumnPlan
     * @param string|null $newKeys 'masked' or 'real': what a caller without a setting of its own gets
     * @throws BadRequestException when the changes contradict each other
     */
    public static function make(AccessRules $before, array $callers, array $changes, ?string $newKeys): AccessRules
    {
        $wanted = [];
        foreach ($changes as $change) {
            $switch = $change['caller']['switch'];
            $value = $change['values'] === self::REAL && $change['except_restricted'] ? 'partly' : $change['values'];
            if (($wanted[$switch] ?? [$value])[0] !== $value) {
                throw new BadRequestException("{$change['caller']['name']} and {$wanted[$switch][1]} have the same role, so they always get the same. Send the same values for both, or give one of them another role.");
            }
            $wanted[$switch] = [$value, $change['caller']['name'], $change['caller']];
        }

        $after = clone $before;
        if ($newKeys !== null && ($newKeys === self::MASKED) !== ($before->mode === 'on')) {
            $after->mode = $newKeys === self::MASKED ? 'on' : 'preview';
        }
        $switches = array_column($callers, 'subject', 'switch');
        foreach ($switches as $switch => $who) {
            // A role only AI sessions use: they get what the role gets, so it is set along with them.
            if ($who->ai && $who->roleId !== null && !isset($switches[$role = CallerList::roleSwitch($who->roleId)])) {
                $switches[$role] = Subject::role($who->roleId);
                if (($wanted[$switch][0] ?? null) === self::REAL) {
                    $wanted[$role] = [self::REAL, $wanted[$switch][1], ['subject' => $switches[$role]]];
                }
            }
        }
        foreach (array_keys($wanted) as $switch) {
            // AI sessions the role may get later keep what they would have got before.
            $id = $switches[$switch]->roleId ?? null;
            if ($id !== null) {
                $switches[CallerList::roleSwitch($id, true)] ??= Subject::role($id, true);
            }
        }

        // Roles and administrators first; AI sessions follow from them.
        foreach ([false, true] as $ai) {
            foreach ($switches as $switch => $who) {
                if ($who->ai === $ai && isset($wanted[$switch])) {
                    self::set($after, $who, $wanted[$switch][0]);
                }
            }
            foreach ($switches as $switch => $who) {
                if ($who->ai === $ai && !isset($wanted[$switch])) {
                    self::keep($after, $before, $who);
                }
            }
        }
        if ($after->ai !== $before->ai) {
            self::pinAi($after, $before, $switches, $wanted);
        }
        foreach ($wanted as $switch => [$value, $name, $caller]) {
            if (self::profile($after, $caller['subject']) !== ($value === 'masked' ? 'masked' : ($value === 'partly' ? 'partly' : 'real'))) {
                throw new BadRequestException($caller['subject']->admin
                    ? "$name can't get real values while administrators are masked. Send real for admins as well."
                    : "$name can't get more than its role: the keys and people with this role are masked. Send real for one of them as well.");
            }
        }

        return $after;
    }

    /** What a caller gets: 'masked', 'real', 'partly' (restricted classes masked) or 'mixed' (it depends on the administrator). */
    public static function profile(AccessRules $rules, Subject $who): string
    {
        $values = EffectiveValues::with($rules);
        if ($who->admin && $who->adminId === null) {
            if (!$values->applies($who)) {
                return 'real';
            }
            if ($who->ai && ($rules->ai !== 'same_as_admins' || $rules->aiAdminsMasked)) {
                return 'masked';
            }

            return match ($rules->adminsMode) {
                'all' => 'real',
                'selected' => $rules->grants === [] ? 'masked' : 'mixed',
                default => 'masked',
            };
        }

        return match ($values->getsAll($who)) {
            true => 'real',
            false => 'masked',
            null => 'partly',
        };
    }

    private static function set(AccessRules $rules, Subject $who, string $value): void
    {
        if ($who->ai) {
            if ($who->admin) {
                $rules->aiAdminsMasked = $value === self::MASKED;
            } else {
                $rules->roles[$who->roleId] = ['enforce_ai' => $value === self::MASKED] + $rules->role($who->roleId);
            }
            // Where masking does not apply, AI sessions get real values as it is.
            if ($value !== self::MASKED && EffectiveValues::with($rules)->applies($who)) {
                $rules->ai = 'same_as_admins';
            }

            return;
        }
        if ($who->admin) {
            if ($value === self::MASKED) {
                $rules->adminsMasked = true;
                $rules->adminsMode = 'none';
            } else {
                $rules->adminsMasked = false;
                $rules->adminsMode = 'all';
            }

            return;
        }
        $rules->roles[$who->roleId] = match ($value) {
            self::MASKED => self::NONE,
            self::REAL => self::ALL,
            // Real values but for restricted classes only exist where masking applies.
            default => ['scope' => 'except_restricted', 'apply_always' => true] + self::ALL,
        } + $rules->role($who->roleId);
    }

    /** Writes down what a caller had, where the new settings would change it. */
    private static function keep(AccessRules $rules, AccessRules $before, Subject $who): void
    {
        $had = self::profile($before, $who);
        if (self::profile($rules, $who) === $had) {
            return;
        }
        if ($who->admin && !$who->ai) {
            if ($had === 'real') {
                $rules->adminsMode = 'all';
            } else {
                $rules->adminsMasked = true; // with the access and the grants there are
            }

            return;
        }
        if (!$who->ai) {
            $had === 'partly'
                ? $rules->roles[$who->roleId] = ['apply_always' => true] + $rules->role($who->roleId)
                : self::set($rules, $who, $had);

            return;
        }
        // An AI session follows the person or role behind it, or is masked: never more than it had.
        $behind = self::profile($rules, $who->admin ? Subject::admin(null) : Subject::role($who->roleId));
        if ($behind === 'masked') {
            return; // masked with it, nothing to set
        }
        self::set($rules, $who, $had === 'real' || $had === $behind ? self::REAL : self::MASKED);
    }

    /**
     * AI sessions now get what the role behind them gets, unless it says otherwise: said for every
     * role with access and for administrators, except where an AI session got or was given real values.
     */
    private static function pinAi(AccessRules $rules, AccessRules $before, array $switches, array $wanted): void
    {
        $open = static function (string $switch) use ($switches, $wanted, $before): bool {
            return isset($wanted[$switch]) ? $wanted[$switch][0] !== self::MASKED : isset($switches[$switch]) && self::profile($before, $switches[$switch]) !== 'masked';
        };
        foreach ($rules->roles as $id => $role) {
            if ($role['enabled'] && !$open(CallerList::roleSwitch($id, true))) {
                $rules->roles[$id]['enforce_ai'] = true;
            }
        }
        if (!$open(CallerList::SWITCH_AI_ADMINS)) {
            $rules->aiAdminsMasked = true;
        }
    }
}
