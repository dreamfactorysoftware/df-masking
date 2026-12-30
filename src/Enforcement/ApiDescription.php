<?php

declare(strict_types=1);

namespace DreamFactory\Core\Masking\Enforcement;

use DreamFactory\Core\Contracts\ServiceResponseInterface;
use DreamFactory\Core\Masking\Resources\Handlers\ColumnHandler;
use DreamFactory\Core\Masking\Support\Catalog;
use DreamFactory\Core\Masking\Support\ColumnFormats;
use DreamFactory\Core\Masking\Support\JsonType;
use DreamFactory\Core\Masking\Support\Tables;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;

/**
 * Says in the API description of a database (GET api_docs/{service}) which of its numeric keys come
 * as stand-in numbers when they are masked, and what an app can do with those; and how each masked
 * column looks in an answer, with an example.
 */
final class ApiDescription
{
    private const SERVICE = 'api_docs';

    /** Words for Support\JsonType. */
    private const KINDS = [
        JsonType::NUMBER => 'number', JsonType::BOOLEAN => 'true or false', JsonType::DATE => 'date', JsonType::DATETIME => 'date and time',
        JsonType::YEAR_MONTH => 'year and month (ISO 8601), text', JsonType::YEAR => 'year (ISO 8601), text', JsonType::TEXT => 'text', JsonType::NULL => 'null',
    ];

    /** Most columns listed with an example. */
    private const MOST = 100;

    private function __construct()
    {
    }

    public static function annotate(object $event): void
    {
        $service = $event->resource ?? null;
        if (!is_string($event->name ?? null) || !str_starts_with($event->name, self::SERVICE . '.') || !is_string($service) || $service === '') {
            return;
        }
        try {
            $response = $event->response ?? null;
            $service = strtolower(explode('/', trim($service, '/'))[0]);
            if (!$response instanceof ServiceResponseInterface || ServiceClass::kindOf($service) !== ServiceClass::COVERED) {
                return;
            }
            $content = $response->getContent();
            if (!is_array($content) || !is_array($content['info'] ?? null)) {
                return;
            }
            $id = (int)ServiceClass::idOf($service);
            $keys = self::keys($id);
            $parts = array_filter([$keys === [] ? null : self::text($keys), self::table($id)]);
            if ($parts === []) {
                return;
            }
            $content['info']['description'] = ltrim(($content['info']['description'] ?? '') . "\n\n" . implode("\n\n", $parts));
            $response->setContent($content);
        } catch (\Throwable $e) {
            Log::debug('df-masking: stand-in numbers could not be added to an API description: ' . $e->getMessage());
        }
    }

    /** @param list<string> $keys */
    public static function text(array $keys): string
    {
        return '**Masked keys.** For callers who get masked values, numeric keys (' . implode(', ', $keys) . ') are stand-in numbers. '
            . 'A stand-in is a negative whole number. It is the same for the same value in every table and answer, so records can be joined on it, '
            . "and it can't be turned back into the stored number without the key of this server. "
            . 'A filter, an id in the path or `ids` with a stand-in finds no record, and related records found by a masked key stay out of the answer. Sent back in an update it leaves the field as it is; a new record with one is refused. '
            . 'The response header `' . Listener::HEADER_MASKED_FIELDS . '` names the masked fields of an answer.';
    }

    /** The masked columns with what a program finds in them, null when there are none. */
    private static function table(int $serviceId): ?string
    {
        $rows = DB::table(Tables::COLUMN)->where('service_id', $serviceId)->whereIn('verdict', ['masked', 'review'])->whereNotNull('class')
            ->orderBy('table_name')->orderBy('ordinal')->orderBy('id')->limit(self::MOST + 1)->get();
        $columns = new ColumnHandler();
        $lines = [];
        foreach ($rows as $row) {
            $format = Catalog::has($row->class) ? ColumnFormats::of($row) : null;
            if ($format === null) {
                continue;
            }
            $value = $columns->inJson($row, (string)$row->class, $format);
            $name = static fn (string $n): string => '`' . str_replace(['`', '|', "\n"], ['', '\\|', ' '], $n) . '`';
            $lines[] = '| ' . $name((string)$row->table_name) . ' | ' . $name((string)$row->column_name) . ' | ' . self::KINDS[$value['json_type']]
                . ' | `' . json_encode($value['json'], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES) . '` |';
        }
        if ($lines === []) {
            return null;
        }
        $more = count($rows) > self::MOST;

        return "**Masked values.** Callers who get masked values find these in place of the stored ones. Sent back in an update, a masked value leaves the field as it is.\n\n"
            . "| Table | Field | Comes as | For example |\n|---|---|---|---|\n" . implode("\n", array_slice($lines, 0, self::MOST))
            . ($more ? "\n\nThere are more masked fields than listed here." : '');
    }

    /** @return list<string> */
    private static function keys(int $serviceId): array
    {
        $names = [];
        foreach (Policy::forService($serviceId) as $column => $entry) {
            if ($entry['format'] === ColumnFormats::NUMBER) {
                $names[] = '`' . $column . '`';
            }
        }
        sort($names);

        return $names;
    }
}
