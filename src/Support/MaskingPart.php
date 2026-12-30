<?php

namespace DreamFactory\Core\Masking\Support;

use DreamFactory\Core\Masking\Decisions\Together;
use DreamFactory\Core\System\Contracts\RulePart;

/**
 * What Data Masking adds to the rules of a server (system/rule_draft, the page of a key link, the configuration file).
 *
 * It only hands on: Drafts\Check::of(), Drafts\Apply::of(), Callers\ForKey::of() and Drafts\File do the work, each with
 * the arguments and the answer of the method here. What is not there is not offered, nor is anything below Gold.
 */
final class MaskingPart implements RulePart
{
    private const CHECK = 'DreamFactory\\Core\\Masking\\Drafts\\Check';
    private const APPLY = 'DreamFactory\\Core\\Masking\\Drafts\\Apply';
    private const FILE_PART = 'DreamFactory\\Core\\Masking\\Drafts\\File';
    private const FOR_KEY = 'DreamFactory\\Core\\Masking\\Callers\\ForKey';

    public function name(): string
    {
        return 'data';
    }

    public function offers(string $what): bool
    {
        $there = match ($what) {
            self::DRAFT => class_exists(self::CHECK) && class_exists(self::APPLY),
            self::KEY => class_exists(self::FOR_KEY),
            self::FILE => RuleFeatures::says(self::FILE_PART),
            default => false,
        };

        return $there && License::isGold();
    }

    public function check(array $draft, array $roles): array
    {
        return call_user_func([self::CHECK, 'of'], $draft, $roles);
    }

    /** Runs a draft with data in it while nobody else changes who gets which values. */
    public function locked(\Closure $do): array
    {
        return Together::locked($do);
    }

    public function apply(array $draft, array $roles): ?\Closure
    {
        return call_user_func([self::APPLY, 'of'], $draft, $roles);
    }

    public function forKey(int $roleId, array $tables): array
    {
        return call_user_func([self::FOR_KEY, 'of'], $roleId, $tables);
    }

    public function export(): array
    {
        return call_user_func([self::FILE_PART, 'export']);
    }

    public function compare(array $part): array
    {
        return call_user_func([self::FILE_PART, 'compare'], $part);
    }
}
