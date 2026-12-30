<?php

declare(strict_types=1);

namespace DreamFactory\Core\Masking\Enforcement;

use DreamFactory\Core\Contracts\ServiceResponseInterface;
use DreamFactory\Core\Masking\Masking\Masker;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Log;

/**
 * Which sensitive fields the answer to an API call held, and how: request attribute "dm.fields" =
 * {masked: [...], real: [...], none: [...]}, names only, at most MAX_NAMES each, for a request log.
 * `none`: those of `masked` the caller got nothing of (Policy::givesNothing()).
 *
 * Sensitive are the columns masking knows as masked or to review, in every mode: with masking Off
 * they are in `real`. No attribute means "not known": no table or routine data, an error, a table
 * no scan has read yet, or a service masking does not cover.
 *
 * Beside it NoRows says why nothing came.
 *
 * note() runs with the final API event and only keeps references; publish() works the names out
 * when the application terminates, after the answer has been sent and before the middleware's
 * terminate(), so no caller waits for it.
 */
final class AnsweredFields
{
    public const ATTRIBUTE = 'dm.fields';
    public const MAX_NAMES = 20;

    /** Records looked at: the records of an answer have the same fields. */
    private const MAX_RECORDS = 500;

    /** @var \WeakMap<object,array>|null HTTP request => what publish() needs */
    private static ?\WeakMap $noted = null;

    private function __construct()
    {
    }

    /**
     * Keeps the answer when the event belongs to the HTTP call itself. Calls DreamFactory makes
     * meanwhile (related records, scripts) address something else, or are followed by the event
     * of the HTTP call, which comes last.
     */
    public static function note(object $event, ?RequestContext $ctx): void
    {
        try {
            $http = app()->bound('request') ? app('request') : null;
            $request = $event->request ?? null;
            $name = $event->name ?? null;
            if (!$http instanceof Request || !is_object($request) || !is_string($name)) {
                return;
            }
            [$service, $resource] = SpecMiddleware::routeOf($http);
            $service = strtolower((string)$service);
            $path = Listener::eventPath($name, strtoupper((string)$request->getMethod()));
            $addressed = Listener::addressed($path, $service, $event->resource ?? null);
            if ($addressed === null) {
                return;
            }
            $asked = explode('/', str_replace('..', '', (string)$resource));
            $segment = $addressed[0] === RequestContext::TABLE ? ['_table'] : ['_proc', '_func'];
            if (!in_array($asked[0], $segment, true) || strcasecmp($asked[1] ?? '', $addressed[1]) !== 0) {
                return;
            }
            self::$noted ??= new \WeakMap();
            $response = $event->response ?? null;
            if (!$response instanceof ServiceResponseInterface || ((int)$response->getStatusCode() >= 400 && !($ctx?->unknownId))) {
                unset(self::$noted[$http]);

                return;
            }
            self::$noted[$http] = [$service, $addressed, $request, $response, $ctx];
        } catch (\Throwable $e) {
            Log::debug('df-masking: the fields of an answer could not be noted: ' . $e->getMessage());
        }
    }

    /** Sets the attribute on the current HTTP request. Never throws. */
    public static function publish(): void
    {
        try {
            $http = self::$noted !== null && app()->bound('request') ? app('request') : null;
            if (!$http instanceof Request || !isset(self::$noted[$http])) {
                return;
            }
            $noted = self::$noted[$http];
            unset(self::$noted[$http]);
            [, , , $response, $ctx] = $noted;
            $failed = (int)$response->getStatusCode() >= 400;
            $noRows = $ctx === null ? null : NoRows::of($response->getContent(), $failed, $ctx);
            if ($noRows !== null) {
                $http->attributes->set(NoRows::ATTRIBUTE, $noRows);
            }
            $fields = $failed ? null : self::of(...$noted);
            if ($fields !== null) {
                $http->attributes->set(self::ATTRIBUTE, $fields);
            }
        } catch (\Throwable $e) {
            Log::debug('df-masking: the fields of an answer could not be listed: ' . $e->getMessage());
        }
    }

    /**
     * @param array{0:string,1:string} $addressed
     * @return array{masked:list<string>,real:list<string>,none:list<string>}|null
     */
    private static function of(string $service, array $addressed, object $request, ServiceResponseInterface $response, ?RequestContext $ctx): ?array
    {
        $content = self::sample($response->getContent());
        [$kind, $item] = $addressed;
        $masker = new ResponseMasker(new Masker(), Listener::wrapper());
        $enforced = $ctx !== null && $ctx->enforcing();

        if ($kind === RequestContext::ROUTINE) {
            $id = ServiceClass::kindOf($service) === ServiceClass::COVERED ? ServiceClass::idOf($service) : null;
            if ($id === null || !is_array($content)) {
                return null;
            }
            $sensitive = [];
            foreach (Policy::forService($id) as $column => $entry) {
                $sensitive[$column] = $entry + ['name' => (string)$column];
            }
            $present = $masker->presentHidden($content, $sensitive);
            $masked = $enforced && $ctx->maskedCaller ? $masker->presentHidden($content, $ctx->hidden) : [];

            // Values without a column name (a scalar result): nothing can be said about them.
            return $present === [] ? null : self::lists($present, $masked);
        }

        $target = TableTarget::resolve($service, $item);
        if ($target === null || Policy::table($target->serviceId, $target->table)['known'] === []) {
            return null;
        }
        $fields = static function (TableTarget $t): array {
            $policy = Policy::table($t->serviceId, $t->table); // reads only: nothing is classified here

            return Listener::fieldsOf($t, Policy::withDerived($t, $policy['masked'], $policy['admin']), static fn (): bool => true);
        };
        $present = $masker->presentHidden(
            $content,
            $fields($target),
            $target->relations === [] ? null : Listener::relationsOf($target, $fields),
            Listener::asListIds($request, $target)
        );

        return self::lists($present, $enforced ? $ctx->maskedNames : [], $enforced ? self::empty($masker, $content, $request, $target, $ctx) : []);
    }

    /** @return list<string> the masked fields of an answer that nothing came of */
    private static function empty(ResponseMasker $masker, mixed $content, object $request, TableTarget $target, RequestContext $ctx): array
    {
        $only = static fn (array $hidden): array => array_filter($hidden, Policy::givesNothing(...));
        $relations = static function (?\Closure $of) use (&$relations, $only): ?\Closure {
            return $of === null ? null : static function (string $relation) use ($of, $relations, $only): ?array {
                $found = $of($relation);

                return $found === null ? null : ['hidden' => $only($found['hidden']), 'relations' => $relations($found['relations'] ?? null)];
            };
        };

        return $masker->presentHidden($content, $only($ctx->hidden), $relations($ctx->relations), Listener::asListIds($request, $target));
    }

    /**
     * @param list<string> $present
     * @param list<string> $masked
     * @param list<string> $none
     * @return array{masked:list<string>,real:list<string>,none:list<string>}
     */
    private static function lists(array $present, array $masked, array $none = []): array
    {
        return [
            'masked' => array_slice(array_values($masked), 0, self::MAX_NAMES),
            'real' => array_slice(array_values(array_diff($present, $masked)), 0, self::MAX_NAMES),
            'none' => array_slice(array_values(array_intersect($masked, $none)), 0, self::MAX_NAMES),
        ];
    }

    private static function sample(mixed $content): mixed
    {
        if (!is_array($content)) {
            return $content;
        }
        $wrapper = Listener::wrapper();
        if (is_array($content[$wrapper] ?? null)) {
            // The first records only, without what stands beside them ("meta").
            return [$wrapper => array_slice($content[$wrapper], 0, self::MAX_RECORDS)];
        }

        return array_is_list($content) ? array_slice($content, 0, self::MAX_RECORDS) : $content;
    }
}
