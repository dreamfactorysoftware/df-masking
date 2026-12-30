<?php

declare(strict_types=1);

namespace DreamFactory\Core\Masking\Enforcement;

/**
 * Why a call that was allowed may have come back empty: covered columns that its filter, or a link between tables, used.
 * Request attribute "dm.no_rows", names only and never a value, for a request log:
 *
 *   {filter: [...], compared: [...], link: [{related: "orders_by_customer_id", column: "customer_id"}, ...]}
 *
 * - `filter`: a condition on these columns was not worked out, so no row could match it;
 * - `compared`: these were compared with the stored value, which is not what the caller sees of them. There may be no
 *   such record, or the caller sent the covered value;
 * - `link`: related records were not found, or not sent, because the column that links the tables is covered.
 *
 * The first two only for an answer without any record, `link` only for related records of which none came. No attribute:
 * there is nothing to say.
 */
final class NoRows
{
    public const ATTRIBUTE = 'dm.no_rows';

    private function __construct()
    {
    }

    /** @return array{filter:list<string>,compared:list<string>,link:list<array{related:string,column:string}>}|null */
    public static function of(mixed $content, bool $failed, RequestContext $ctx): ?array
    {
        if ($ctx->kind !== RequestContext::TABLE || $ctx->target === null || !$ctx->enforcing()) {
            return null;
        }
        $filter = $compared = $link = [];
        if ($failed ? $ctx->unknownId : self::isEmpty($content)) {
            foreach ($ctx->dropped as $item) {
                [$kind, $column] = array_pad(explode(':', $item, 2), 2, '');
                if ($kind === 'filter' || $kind === 'having') {
                    $filter[$column] = $column;
                }
            }
            $compared = array_diff($ctx->compared, $filter);
        } elseif (!$failed) {
            $link = self::links($content, $ctx, $ctx->target);
        }
        if ($filter === [] && $compared === [] && $link === []) {
            return null;
        }
        $most = AnsweredFields::MAX_NAMES;

        return [
            'filter'   => array_slice(array_values($filter), 0, $most),
            'compared' => array_slice(array_values($compared), 0, $most),
            'link'     => array_slice($link, 0, $most),
        ];
    }

    private static function isEmpty(mixed $content): bool
    {
        $wrapper = Listener::wrapper();
        if (is_array($content) && array_key_exists($wrapper, $content)) {
            $content = $content[$wrapper];
        }

        // 0 is what count_only answers
        return in_array($content, [null, [], '', 0, '0'], true);
    }

    /** @return list<array{related:string,column:string}> */
    private static function links(mixed $content, RequestContext $ctx, TableTarget $target): array
    {
        if ($target->relations === [] || !is_array($content)) {
            return [];
        }
        $out = [];
        foreach (self::emptyRelations($content, $target) as $key => $name) {
            $relation = $target->relations[$key];
            $link = $relation['link'] ?? [];
            $column = null;
            if (in_array($name, $ctx->maskedNames, true)) {
                // There were some, and they were not sent.
                $column = array_values(array_intersect_key($ctx->hidden, $link))[0]['name'] ?? null;
            } else {
                $column = self::lookedFor($relation, $link, $ctx, $target);
            }
            if ($column !== null) {
                $out[] = ['related' => $name, 'column' => (string)$column];
            }
        }

        return $out;
    }

    /**
     * The covered column of the related table by which its records could not be looked for.
     *
     * @param array<string,string> $link
     */
    private static function lookedFor(array $relation, array $link, RequestContext $ctx, TableTarget $target): ?string
    {
        if ($ctx->inner === [] || $link === [] || empty($relation['ref_table'])) {
            return null;
        }
        $id = $relation['ref_service_id'] ?? null;
        $service = $id === null || $id === $target->serviceId ? $target->service : app('df.service')->getServiceNameById($id);
        $other = is_string($service) && $service !== '' ? TableTarget::resolve($service, (string)$relation['ref_table']) : null;
        foreach ($other === null ? [] : $ctx->inner as [$serviceId, $table, $item]) {
            [$kind, $name] = array_pad(explode(':', $item, 2), 2, '');
            if ($kind === 'filter' && $serviceId === $other->serviceId && $table === $other->table
                && in_array(strtolower($other->fields[strtolower($name)]['column'] ?? $name), $link, true)) {
                return $name;
            }
        }

        return null;
    }

    /** @return array<string,string> relations asked for of which no record has any: lower-cased name => name in the answer */
    private static function emptyRelations(array $content, TableTarget $target): array
    {
        $wrapper = Listener::wrapper();
        $records = is_array($content[$wrapper] ?? null) ? $content[$wrapper] : $content;
        $empty = [];
        foreach (array_is_list($records) ? $records : [$records] as $record) {
            if (!is_array($record)) {
                return [];
            }
            foreach ($record as $name => $value) {
                $key = strtolower((string)$name);
                if (isset($target->relations[$key]) && !isset($target->fields[$key])) {
                    $none = $value === null || $value === [];
                    $empty[$key] = $none && ($empty[$key] ?? true) !== false ? (string)$name : false;
                }
            }
        }

        return array_filter($empty, 'is_string');
    }
}
