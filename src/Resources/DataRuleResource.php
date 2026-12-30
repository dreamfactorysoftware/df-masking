<?php

namespace DreamFactory\Core\Masking\Resources;

use DreamFactory\Core\Masking\Support\Caller;
use DreamFactory\Core\Masking\Support\License;
use DreamFactory\Core\System\Components\RuleError;
use DreamFactory\Core\System\Resources\RuleResource;

/**
 * What data_sheet and data_decision share: only administrators who may do everything, and 404 `not_set_up` until
 * available() and on license levels below Gold.
 */
abstract class DataRuleResource extends RuleResource
{
    /** @throws \DreamFactory\Core\Exceptions\RestException */
    protected function requireAdmin(): void
    {
        if (!Caller::current()->isSysAdmin()) {
            throw RuleError::of(403, 'full_admins_only', 'Only a system administrator can see and change who gets which values.');
        }
    }

    /** @throws \DreamFactory\Core\Exceptions\RestException */
    protected function requireSetUp(): void
    {
        $this->requireAdmin();
        static::requireThere();
    }

    /** The same for a call without a session. @throws \DreamFactory\Core\Exceptions\RestException */
    protected static function requireThere(): void
    {
        if (!License::isGold() || !static::available()) {
            throw RuleError::notSetUp();
        }
    }
}
