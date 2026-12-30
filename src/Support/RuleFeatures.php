<?php

namespace DreamFactory\Core\Masking\Support;

use DreamFactory\Core\Masking\Callers\Hours;
use DreamFactory\Core\Masking\Callers\LaterColumns;
use DreamFactory\Core\Masking\Drafts\File;
use DreamFactory\Core\Masking\Resources\DataDecision;
use DreamFactory\Core\Masking\Resources\DataSheet;
use Illuminate\Support\Facades\Log;

/**
 * What Data Masking can do for the rules of a server, for `features` of GET system/data_masking. A feature is named
 * only when its class says so itself, with a static method that is true once the code and its tables are there.
 */
final class RuleFeatures
{
    /** Feature => class and method. A class or method that is not there says no. */
    private const ASKED = [
        'data_sheet' => [DataSheet::class, 'available'],
        'hold' => [CallerColumns::class, 'storesHeld'],
        'caller_format' => [CallerColumns::class, 'storesFormat'],
        'real_for_hours' => [Hours::class, 'available'],
        'decisions' => [DataDecision::class, 'available'],
        'config_masks' => [File::class, 'available'],
        'later_columns' => [LaterColumns::class, 'available'],
    ];

    /** The resources need a df-system that knows about rules. */
    private const CONTRACT = 'DreamFactory\\Core\\System\\Contracts\\RulePart';

    /** @return list<string> */
    public static function all(): array
    {
        return interface_exists(self::CONTRACT)
            ? array_keys(array_filter(self::ASKED, static fn (array $ask): bool => self::says(...$ask)))
            : [];
    }

    public static function says(string $class, string $method = 'available'): bool
    {
        try {
            return class_exists($class) && method_exists($class, $method) && $class::$method();
        } catch (\Throwable $e) {
            Log::warning("df-masking: $class cannot tell whether it is set up: " . $e->getMessage());

            return false;
        }
    }

    private function __construct()
    {
    }
}
