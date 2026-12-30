<?php

namespace DreamFactory\Core\Masking\Decisions;

use DreamFactory\Core\System\Components\RuleError;
use DreamFactory\Core\System\Components\ServerPlace;

/** Times of the tables about decisions, which are in UTC, and the days people name, which are those of the server. */
final class Clock
{
    private const STORED = 'Y-m-d H:i:s';

    public static function now(int $seconds = 0): string
    {
        return gmdate(self::STORED, now()->getTimestamp() + $seconds);
    }

    /** The last second of a day. */
    public static function endOf(string $day): string
    {
        return ServerPlace::endOf($day)->format(self::STORED);
    }

    /** As the database returns it, some with fractions of a second. */
    public static function read(mixed $time): ?string
    {
        return $time === null ? null : substr((string)$time, 0, 19);
    }

    public static function iso(mixed $time): ?string
    {
        return $time === null ? null : strtr((string)self::read($time), [' ' => 'T']) . 'Z';
    }

    /** Unix seconds. */
    public static function seconds(mixed $time): int
    {
        return (int)strtotime(self::read($time) . ' UTC');
    }

    /** The day a time falls on here. */
    public static function dayOf(mixed $time): string
    {
        return \Illuminate\Support\Carbon::createFromTimestamp(self::seconds($time), ServerPlace::timezone())->format('Y-m-d');
    }

    /** Whether a day is over. */
    public static function isOver(?string $day): bool
    {
        return $day !== null && $day < ServerPlace::day();
    }

    /** @throws \DreamFactory\Core\Exceptions\RestException 400 with the name of the field */
    public static function dayIn(mixed $day, string $field, int $from, int $to): string
    {
        if (!ServerPlace::isDay($day) || $day < ServerPlace::day($from) || $day > ServerPlace::day($to)) {
            throw RuleError::of(400, $field, "'$field' is a day from " . ServerPlace::day($from) . ' to ' . ServerPlace::day($to) . '.');
        }

        return $day;
    }

    private function __construct()
    {
    }
}
