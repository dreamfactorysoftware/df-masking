<?php

namespace DreamFactory\Core\Masking\Baselines;

use DreamFactory\Core\Masking\Support\Settings;

/**
 * The baseline an instance works towards: one setting for all administrators, so everybody opens
 * the same checklist. Choosing one changes nothing else, Apply does that. As long as nobody chose
 * one, it is the baseline applied last.
 */
final class ChosenBaseline
{
    private function __construct()
    {
    }

    /**
     * @param array<string,array{applied_at:?int,adopted_at:?int,adopted_by:?string}>|null $adopted State::$adopted
     * @return array{id:?string,by:?string,at:?int}
     */
    public static function get(?array $adopted): array
    {
        $stored = Settings::get(Settings::CHOSEN_BASELINE);
        if (is_array($stored) && array_key_exists('id', $stored)
            && ($stored['id'] === null || (is_string($stored['id']) && BaselineRegistry::get($stored['id']) !== null))) {
            return ['id' => $stored['id'], 'by' => $stored['by'] ?? null, 'at' => isset($stored['at']) ? (int)$stored['at'] : null];
        }
        $last = null;
        foreach ($adopted ?? [] as $id => $a) {
            $at = $a['applied_at'] ?? $a['adopted_at'] ?? 0;
            if (BaselineRegistry::get((string)$id) !== null && ($last === null || $at > $last['at'])) {
                $last = ['id' => (string)$id, 'by' => $a['adopted_by'] ?? null, 'at' => $at];
            }
        }

        return $last === null ? ['id' => null, 'by' => null, 'at' => null] : ['at' => $last['at'] ?: null] + $last;
    }

    /** @param string|null $id null = none, also when one is applied */
    public static function set(?string $id, string $by, int $now): void
    {
        Settings::set(Settings::CHOSEN_BASELINE, ['id' => $id, 'by' => mb_substr($by, 0, 255), 'at' => $now]);
    }

    /** Back to "nobody chose one". */
    public static function forget(): void
    {
        if (Settings::has(Settings::CHOSEN_BASELINE)) {
            Settings::forget(Settings::CHOSEN_BASELINE);
        }
    }
}
