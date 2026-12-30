<?php

namespace DreamFactory\Core\Masking\Decisions;

use DreamFactory\Core\Exceptions\RestException;
use DreamFactory\Core\Masking\Callers\ColumnPlan;
use DreamFactory\Core\Masking\Callers\Gets;
use DreamFactory\Core\Masking\Callers\Reach;
use DreamFactory\Core\Masking\Drafts\Plan;
use DreamFactory\Core\Masking\Support\AccessRules;
use DreamFactory\Core\Masking\Support\CallerColumns;
use DreamFactory\Core\Masking\Support\Catalog;
use DreamFactory\Core\Masking\Support\ColumnFormats;
use DreamFactory\Core\Masking\Support\Subject;
use DreamFactory\Core\System\Components\RuleError;

/**
 * Columns people are asked about, and what callers get of them now. Words for what a caller gets: real, covered, held,
 * or format:<format>.
 */
final class Columns
{
    public const REAL = 'real';
    public const COVERED = 'covered';
    public const FORMAT = 'format:';

    public readonly Reach $reach;
    public readonly Gets $gets;

    public function __construct()
    {
        $this->reach = new Reach();
        $this->gets = new Gets(AccessRules::stored(), $this->reach);
    }

    /** @return array{0:int,1:string} id and name @throws RestException */
    public function service(mixed $name): array
    {
        if (!is_string($name) || $name === '') {
            throw RuleError::of(400, 'service', "Send 'service', the name of an API.");
        }
        $id = $this->reach->serviceId($name);

        return $id === null
            ? throw RuleError::of(404, 'service', "'$name' is not a database API that Data Masking covers.")
            : [$id, (string)$this->reach->serviceName($id)];
    }

    /**
     * The columns named, as "claim.email" or {table, column}.
     *
     * @return list<string> places
     * @throws RestException
     */
    public function named(int $service, mixed $columns): array
    {
        if (!is_array($columns) || !array_is_list($columns) || $columns === []) {
            throw RuleError::of(400, 'columns', "'columns' is a list of names such as \"claim.email\".");
        }
        $out = [];
        foreach ($columns as $one) {
            $out[] = $this->find($service, $one) ?? throw RuleError::of(400, 'columns', 'A column was not found: '
                . (is_string($one) ? $one : (string)json_encode($one, JSON_INVALID_UTF8_SUBSTITUTE | JSON_UNESCAPED_SLASHES)) . '. Scan the API first.');
        }

        return array_values(array_unique($out));
    }

    private function find(int $service, mixed $one): ?string
    {
        if (is_array($one) && is_string($one['table'] ?? null) && is_string($one['column'] ?? null)) {
            $place = CallerColumns::place($service, $one['table'], $one['column']);

            return $this->reach->column($place) === null ? null : $place;
        }
        // names may have dots in them
        for ($at = is_string($one) ? strrpos($one, '.') : false; $at !== false && $at > 0; $at = strrpos(substr($one, 0, $at), '.')) {
            $place = CallerColumns::place($service, substr($one, 0, $at), substr($one, $at + 1));
            if ($this->reach->column($place) !== null) {
                return $place;
            }
        }

        return null;
    }

    /** @return list<string> every column of a kind a caller can read in an API */
    public function ofKind(int $service, string $kind, Subject $who): array
    {
        $out = [];
        foreach ($this->reach->tables() as $table) {
            if ($table['service_id'] === $service && $this->reach->mayRead($who, $service, $table['table'])) {
                foreach ($table['columns'] as $row) {
                    if ($row->verdict === 'masked' && $row->class === $kind) {
                        $out[] = $row->place;
                    }
                }
            }
        }

        return $out;
    }

    /** What a caller gets of a column now. */
    public function now(Subject $who, string $place): string
    {
        return Plan::word($this->gets->form($who, $place));
    }

    /** @param list<string> $places the word for all of them, or `part` */
    public function together(Subject $who, array $places): string
    {
        $words = array_values(array_unique(array_map(fn (string $place): string => $this->now($who, $place), $places)));

        return count($words) === 1 ? $words[0] : 'part';
    }

    /**
     * How a column stands, for comparing later whether somebody else changed it: with a caller what it gets, without one
     * what the scan and people say about it. Null when it is gone.
     */
    public function stand(?Subject $who, string $place): ?string
    {
        $row = $this->reach->column($place);

        return match (true) {
            $row === null => null,
            $who === null => "$row->verdict|$row->class|" . ($row->source === 'admin' ? 'admin' : ''),
            default => "$row->verdict|$row->class|" . $this->now($who, $place),
        };
    }

    /** Whether a column that is covered for a caller as one answer says comes so. */
    public function isSo(Subject $who, string $place, string $answer): bool
    {
        $now = $this->now($who, $place);
        if (str_starts_with($answer, self::FORMAT)) {
            return $now !== self::REAL && $this->gets->formatOf($who, $place) === substr($answer, strlen(self::FORMAT));
        }

        return $answer === self::REAL ? $now === self::REAL : $now !== self::REAL;
    }

    /** @param list<string> $places @return list<string> the formats all of these columns can have */
    public function formats(array $places): array
    {
        if ($places === [] || !CallerColumns::storesFormat()) {
            return [];
        }
        $all = array_map(function (string $place): array {
            $row = $this->reach->column($place);

            return $row === null || !Catalog::has($row->class) ? []
                : ColumnFormats::allowed((string)$row->class, (string)$row->column_name, $row->db_type ?? null, $row->{ColumnFormats::KEY_KIND} ?? null);
        }, $places);

        return array_values(count($all) === 1 ? $all[0] : array_intersect(...$all));
    }

    /** Whether a caller would see more of a column than now: the real value, or a form that shows more of it. */
    public static function showsMore(Gets $was, Gets $is, Subject $who, string $place): bool
    {
        if ($was->column($who, $place)) {
            return false;
        }
        if ($is->column($who, $place)) {
            return true;
        }
        $then = (string)$is->formatOf($who, $place);

        return ColumnFormats::lessOf($then, (string)$was->formatOf($who, $place)) !== $then;
    }

    /**
     * What PATCH data_masking/callers takes for these answers. Only the columns that are named change: keys linked to
     * them stay as they are.
     *
     * @param list<array{who:string,places:list<string>,answer:string}> $answers
     * @return array{changes:list<array>}
     */
    public function body(array $answers): array
    {
        $changes = [];
        foreach ($answers as $one) {
            $changes[$one['who']] ??= ['who' => $one['who'], 'links' => 'keep', 'columns' => []];
            foreach ($one['places'] as $place) {
                [$service, $table, $column] = CallerColumns::parts($place);
                $changes[$one['who']]['columns'][] = ['service' => (string)$this->reach->serviceName($service), 'table' => $table, 'column' => $column]
                    + (str_starts_with($one['answer'], self::FORMAT)
                        ? ['values' => ColumnPlan::MASKED, 'format' => substr($one['answer'], strlen(self::FORMAT))]
                        : ['values' => $one['answer'] === self::REAL ? self::REAL : ColumnPlan::MASKED]);
            }
        }

        return ['changes' => array_values($changes)];
    }

    /** @return array{table:string,column:string} */
    public static function pair(string $place): array
    {
        [, $table, $column] = CallerColumns::parts($place);

        return ['table' => $table, 'column' => $column];
    }
}
