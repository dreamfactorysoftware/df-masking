<?php

namespace DreamFactory\Core\Masking\Decisions;

use DreamFactory\Core\Exceptions\ConflictResourceException;
use DreamFactory\Core\Exceptions\RestException;
use DreamFactory\Core\Masking\Resources\Handlers\AccessHandler;
use DreamFactory\Core\Masking\Support\Access;
use DreamFactory\Core\Masking\Support\Activity;
use DreamFactory\Core\Masking\Support\CallerColumns;
use DreamFactory\Core\Masking\Support\PolicyVersion;
use DreamFactory\Core\Masking\Support\Settings;
use DreamFactory\Core\System\Components\AllOrNothing;
use DreamFactory\Core\System\Components\RuleError;

/** What somebody said, the settings that follow and the record of it: one after the other for the server, and all or nothing. */
final class Together
{
    /**
     * @param \Closure():array $do
     * @throws RestException
     */
    public static function run(\Closure $do): array
    {
        return self::locked(static fn (): array => AllOrNothing::run(static function (AllOrNothing $all) use ($do): array {
            // a call before the commit may have kept the settings from before under the number of now
            $all->afterwards(self::refresh(...));

            return $do();
        }));
    }

    /**
     * Nobody else changes who gets which values while $do runs, which may have a transaction in it.
     *
     * @param \Closure():array $do
     * @throws RestException 409 `busy`
     */
    public static function locked(\Closure $do): array
    {
        try {
            return AccessHandler::locked($do);
        } catch (ConflictResourceException $e) {
            throw isset(((array)$e->getContext())['code']) ? $e : RuleError::of(409, 'busy', $e->getMessage());
        } catch (RestException $e) {
            $context = (array)$e->getContext();
            if (($context['code'] ?? null) === 'super_admin' || ($e->getStatusCode() === 403 && ($context['step'] ?? null) === 'data')) {
                Activity::log('blocked', Who::BLOCKED); // what was logged within the transaction is gone with it
            }
            throw $e;
        }
    }

    public static function refresh(): void
    {
        Settings::flush();
        PolicyVersion::bump();
        Access::forget();
        CallerColumns::forget();
    }

    private function __construct()
    {
    }
}
