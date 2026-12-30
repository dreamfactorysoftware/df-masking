<?php

namespace DreamFactory\Core\Masking\Sheet;

use DreamFactory\Core\Masking\Callers\Gets;
use DreamFactory\Core\Masking\Callers\Reach;
use DreamFactory\Core\Masking\Support\CallerColumns;
use DreamFactory\Core\Masking\Support\Catalog;
use DreamFactory\Core\Masking\Support\EffectiveValues;
use DreamFactory\Core\Masking\Support\Subject;

/**
 * What callers get of the personal data in a table, kind by kind: real, covered, or part of it. The answer for one
 * column is that of Gets::column() (EffectiveValues); columns nothing is set for singly are asked about by their tier
 * and not one by one, so that a sheet of hundreds of tables and callers takes no time.
 */
final class Kinds
{
    public const REAL = 'real';
    public const COVERED = 'covered';
    public const PART = 'part';

    /** A class the catalog does not know (any more). */
    private const OTHER = 'other';

    private readonly EffectiveValues $values;

    /** @var array<string,array<string,array>> caller => place => what is stored for this one column, also through the role behind an AI session */
    private array $single = [];

    /** @var array<string,array<int,array<string,true>>> caller => API => tables of these columns */
    private array $tables = [];

    /** @var array<string,array<string,bool>> caller => tier => real */
    private array $general = [];

    /** @var array<string,array> columns masked for a caller that are not personal for others, by service and table */
    private array $linked = [];

    public function __construct(private readonly Gets $gets, private readonly Reach $reach)
    {
        $this->values = EffectiveValues::with($gets->rules);
    }

    public static function name(?string $class): string
    {
        return Catalog::has($class) ? (string)$class : self::OTHER;
    }

    /** Real, for a column that is personal or waits for a decision. */
    public function isReal(Subject $who, object $column): bool
    {
        return isset($this->singleOf($who)[$column->place])
            ? $this->gets->column($who, $column->place)
            : !$column->sensitive || $this->gets->general($who, $column->tier);
    }

    /**
     * @param list<object>       $columns rows of Reach
     * @param list<string|null>  $tiers   of tiersOf()
     * @param bool               $single  singleIn(): whether single columns of the table are set for the caller
     */
    public function by(Subject $who, array $columns, array $tiers, bool $single): string
    {
        $real = $covered = false;
        foreach ($single ? [] : $tiers as $tier) {
            $tier === null || $this->general($who, $tier) ? $real = true : $covered = true;
        }
        if (!$single) {
            return $real ? ($covered ? self::PART : self::REAL) : self::COVERED;
        }
        foreach ($columns as $column) {
            $this->isReal($who, $column) ? $real = true : $covered = true;
        }

        return $real ? ($covered ? self::PART : self::REAL) : self::COVERED;
    }

    /**
     * The tiers of some columns, each once; null for columns that are not sensitive.
     *
     * @param list<object> $columns rows of Reach
     * @return list<string|null>
     */
    public static function tiersOf(array $columns): array
    {
        return array_values(array_unique(array_map(static fn (object $c): ?string => $c->sensitive ? $c->tier : null, $columns)));
    }

    private function general(Subject $who, string $tier): bool
    {
        return $this->general[(string)$who->key()][$tier] ??= $this->gets->general($who, $tier);
    }

    /** Whether something is set for a caller for single columns of a table. */
    public function singleIn(Subject $who, int $serviceId, string $table): bool
    {
        $key = (string)$who->key();
        if (!isset($this->tables[$key])) {
            $this->tables[$key] = [];
            foreach (array_keys($this->singleOf($who)) as $place) {
                [$service, $of] = CallerColumns::parts((string)$place);
                $this->tables[$key][$service][$of] = true;
            }
        }

        return isset($this->tables[$key][$serviceId][$table]);
    }

    /** @return list<string> columns of a table that are held back from a caller: a hold ends when the column has a kind. With Gets::NOTHING those somebody chose it for */
    public function held(Subject $who, int $serviceId, string $table, string $form = Gets::HELD): array
    {
        $out = [];
        foreach ($this->singleOf($who) as $place => $row) {
            if ($row['gets'] === CallerColumns::HELD) {
                [$service, $of, $column] = CallerColumns::parts((string)$place);
                if ($service === $serviceId && $of === $table && $this->gets->form($who, (string)$place) === $form) {
                    $out[] = $column;
                }
            }
        }

        return $out;
    }

    /**
     * Keys that are masked for this caller alone, because they name the same record as a personal one.
     *
     * @return array<string,list<string>> kind => columns
     */
    public function linkedKeys(Subject $who, int $serviceId, string $table): array
    {
        $key = (string)$who->key();
        if (!isset($this->linked[$key])) {
            $this->linked[$key] = [];
            foreach ($this->singleOf($who) as $place => $row) {
                $place = (string)$place;
                if (($row['class'] ?? null) !== null && !$this->reach->column($place)?->sensitive && null !== $class = $this->gets->classOf($who, $place)) {
                    [$service, $of, $column] = CallerColumns::parts($place);
                    $this->linked[$key]["$service|$of"][self::name($class)][] = $column;
                }
            }
        }

        return $this->linked[$key]["$serviceId|$table"] ?? [];
    }

    /** The form a column has for this caller alone, when it has one. */
    public function formatOf(Subject $who, string $place): ?string
    {
        $form = isset($this->singleOf($who)[$place]) ? $this->gets->form($who, $place) : '';

        return str_starts_with($form, Gets::FORMAT) ? substr($form, strlen(Gets::FORMAT)) : null;
    }

    /** Whether something is set for a caller for single columns. */
    public function hasSingle(Subject $who): bool
    {
        return $this->singleOf($who) !== [];
    }

    /** @return array<string,array> */
    private function singleOf(Subject $who): array
    {
        $key = (string)$who->key();
        if (!isset($this->single[$key])) {
            $own = $this->values->columnsOf($who);
            // what is behind an AI session holds for it as well; of two the one that holds back counts
            $behind = $who->ai ? $this->values->columnsOf($who->behind()) : [];
            foreach ($behind as $place => $row) {
                if (!isset($own[$place]) || $row['gets'] === CallerColumns::HELD) {
                    $own[$place] = $row;
                }
            }
            $this->reach->load(array_map('strval', array_keys($own)));
            $this->single[$key] = $own;
        }

        return $this->single[$key];
    }
}
