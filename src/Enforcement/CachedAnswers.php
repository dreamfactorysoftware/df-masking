<?php

declare(strict_types=1);

namespace DreamFactory\Core\Masking\Enforcement;

use DreamFactory\Core\Masking\Support\Access;
use DreamFactory\Core\Masking\Support\Caller;
use DreamFactory\Core\Masking\Support\Catalog;
use DreamFactory\Core\Masking\Support\EffectiveValues;
use DreamFactory\Core\Masking\Support\PolicyVersion;
use DreamFactory\Core\Masking\Support\Subject;
use Illuminate\Support\Facades\Cache;

/**
 * Services that keep their answers (cache_enabled) keep one for each set of parameters. A masked
 * caller's GET carries a parameter for its view (which tiers and which single columns are masked,
 * under which settings), so the service keeps one answer per view, with what other calls put into it:
 * related records of a database service, whatever a script service read. Callers who are not masked
 * send nothing extra and share theirs.
 */
final class CachedAnswers
{
    public const PARAMETER = 'dm_view';

    private const SCRIPT_GROUP = 'Script';
    /** DreamFactory's cache entry with the settings of a service (ServiceManager::getDbConfig). */
    private const SERVICE_KEY = 'service_mgr:';

    private function __construct()
    {
    }

    /** For a caller masking applies to, before the service looks for a kept answer. */
    public static function separate(object $request, string $path, string $service, Caller $caller): void
    {
        if (strtoupper((string)$request->getMethod()) !== 'GET' || !self::holdsOtherCalls($path, $service) || !self::keeps($service)) {
            return;
        }
        $masked = array_values(array_filter(Catalog::tiers(), static fn (string $tier): bool => !Access::callerSeesRealValues($caller, $tier)));
        $values = EffectiveValues::live();
        $who = Subject::of($caller);
        $columns = $values->hasColumns($who) ? $who->key() : '';
        if ($masked !== [] || $columns !== '') {
            $view = implode(',', $masked) . '|' . PolicyVersion::current() . ($columns === '' ? '' : '|' . $columns);
            $request->setParameter(self::PARAMETER, substr(hash_hmac('sha256', $view, (string)config('app.key')), 0, 16));
        }
    }

    private static function holdsOtherCalls(string $path, string $service): bool
    {
        $rest = substr($path, strlen($service) + 1);
        if ($rest === '_table' || str_starts_with($rest, '_table.')) {
            return ServiceClass::kindOf($service) !== ServiceClass::OTHER;
        }
        $type = ServiceClass::typeOf($service);

        return $type !== null && app('df.service')->getServiceType($type)?->getGroup() === self::SCRIPT_GROUP;
    }

    /** Whether the service keeps answers; yes when its settings are not at hand. */
    private static function keeps(string $service): bool
    {
        $settings = Cache::get(self::SERVICE_KEY . $service);
        $config = is_array($settings) ? $settings['config'] ?? null : null;

        return !is_array($config) || filter_var($config['cache_enabled'] ?? false, FILTER_VALIDATE_BOOLEAN);
    }
}
