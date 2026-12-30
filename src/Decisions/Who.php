<?php

namespace DreamFactory\Core\Masking\Decisions;

use DreamFactory\Core\Exceptions\RestException;
use DreamFactory\Core\Masking\Support\Activity;
use DreamFactory\Core\Masking\Support\Caller;
use DreamFactory\Core\System\Components\RuleError;

/** Who is signed in, and what they may do about decisions. */
final class Who
{
    public const BLOCKED = 'Blocked an attempt to decide who gets real values';

    private const LENGTH = 120;

    /** @throws RestException AI sessions read decisions and make none */
    public static function requirePerson(): void
    {
        if (Caller::current()->isAi()) {
            Activity::log('blocked', 'Blocked an attempt to decide about data');
            throw RuleError::of(403, 'ai', 'AI and MCP sessions cannot decide who gets which values.');
        }
    }

    /** @throws RestException */
    public static function requireSuperAdmin(string $message): void
    {
        self::requirePerson();
        if (!Caller::current()->isSuperAdmin()) {
            Activity::log('blocked', self::BLOCKED);
            throw RuleError::of(403, 'super_admin', $message);
        }
    }

    public static function id(): ?int
    {
        return Caller::current()->userId();
    }

    public static function name(): string
    {
        return self::clip(Caller::current()->label());
    }

    public static function clip(string $name): string
    {
        return mb_strimwidth($name, 0, self::LENGTH, '…');
    }

    private function __construct()
    {
    }
}
