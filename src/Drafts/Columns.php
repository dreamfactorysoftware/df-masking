<?php

namespace DreamFactory\Core\Masking\Drafts;

use DreamFactory\Core\Masking\Callers\Gets;
use DreamFactory\Core\Masking\Resources\Handlers\ColumnHandler;
use DreamFactory\Core\Masking\Scanner\ScanVerdict;
use DreamFactory\Core\Masking\Support\CallerColumns;
use DreamFactory\Core\Masking\Support\Catalog;
use DreamFactory\Core\Masking\Support\ColumnFormats;
use DreamFactory\Core\Masking\Support\Suggestions;
use DreamFactory\Core\Masking\Support\Tables;
use DreamFactory\Core\Masking\Support\Why;
use Illuminate\Support\Facades\DB;

/**
 * The columns of a draft one by one, for each role: why there is something to decide, what the role gets of it, and what
 * it would get with each answer. The examples are the covered ones the scan kept, or made up; no row is read.
 *
 * Of a new role these are the columns of every table it may read; of a role that exists, those of the tables it may read
 * then and not now, that `data` names, or that `look` asks about.
 */
final class Columns
{
    private const REAL = 'real';
    private const COVERED = 'covered';
    private const HELD = 'held';
    private const FORMAT = 'format:';

    private readonly ColumnHandler $examples;
    /** @var array<int,Suggestions> by service */
    private array $suggestions = [];
    /** @var array<string,object> place => the whole dm_column row */
    private array $rows = [];

    private function __construct(private readonly Plan $plan)
    {
        $this->examples = new ColumnHandler();
    }

    /** @return array{columns:list<array>,more:int} */
    public static function of(Plan $plan, int $most): array
    {
        $self = new self($plan);
        $places = [];
        foreach ($plan->who as $ref => $who) {
            foreach ($self->placesOf((string)$ref) as $place) {
                $places[] = [(string)$ref, $place];
            }
        }
        $listed = array_slice($places, 0, $most);
        $self->read(array_column($listed, 1));

        return [
            'columns' => array_values(array_filter(array_map(static fn (array $one): ?array => $self->column(...$one), $listed))),
            'more' => count($places) - count($listed),
        ];
    }

    /** @return list<string> */
    private function placesOf(string $ref): array
    {
        $who = $this->plan->who[$ref];
        $asked = [];
        foreach ([...$this->plan->draft['data'] ?? [], ...$this->plan->draft['look'] ?? []] as $row) {
            if ($row['role'] === $ref) {
                $asked[$this->plan->reachIs->serviceId($row['service']) . "\0" . $row['table']] = true;
            }
        }
        $out = [];
        foreach ($this->plan->tables($ref, $this->plan->reachIs, true) as $table) {
            $may = $this->plan->reachIs->mayRead($who, $table['service_id'], $table['table']);
            $isNew = $this->plan->roles[$ref] === null || !$this->plan->reachWas->mayRead($who, $table['service_id'], $table['table']);
            if ($may && ($isNew || isset($asked[$table['service_id'] . "\0" . $table['table']]))) {
                array_push($out, ...$table['places']);
            }
        }

        return $out;
    }

    /** @param list<string> $places */
    private function read(array $places): void
    {
        $tables = [];
        foreach ($places as $place) {
            [$service, $table] = CallerColumns::parts($place);
            $tables[$service][$table] = true;
        }
        foreach ($tables as $service => $names) {
            foreach (array_chunk(array_map('strval', array_keys($names)), 200) as $chunk) {
                foreach (DB::table(Tables::COLUMN)->where('service_id', $service)->whereIn('table_name', $chunk)->get() as $row) {
                    $this->rows[CallerColumns::place((int)$service, (string)$row->table_name, (string)$row->column_name)] = $row;
                }
            }
        }
    }

    private function column(string $ref, string $place): ?array
    {
        $row = $this->rows[$place] ?? null;
        if ($row === null) {
            return null;
        }
        $reach = $this->plan->reachIs;
        $who = $this->plan->who[$ref];
        $open = $reach->toDecide($place);
        $personal = $row->verdict !== 'clear' && Catalog::has($row->class) ? (string)$row->class : null;
        $class = $personal ?? $this->plan->is->classOf($who, $place);
        $form = $this->plan->is->form($who, $place);
        [$service, $table, $name] = CallerColumns::parts($place);
        $isThere = $this->plan->roles[$ref] !== null && $this->plan->reachWas->mayRead($who, $service, $table);

        $choices = $this->choices($row, $personal, $open['class'] ?? null);
        $nothing = $this->nothing($row, $personal);
        $gets = Plan::word($form);
        // What the role has already is known with its example, also where nobody would be offered it.
        if (str_starts_with($gets, Gets::FORMAT) && !in_array($gets, [...array_column($choices, 'gets'), $nothing['gets'] ?? null], true)) {
            $format = (string)$this->plan->is->formatOf($who, $place);
            $choices[] = ['gets' => $gets, 'format' => $format, 'example' => $this->examples->exampleAs($row, $personal ?? $class, $format)];
        }

        return [
            'role' => $ref, 'service' => (string)$reach->serviceName($service), 'table' => $table, 'column' => $name,
            'id' => $reach->id($place), 'type' => (string)($row->db_type ?? ''),
            'class' => $class,
            'undecided' => $open !== null,
            'why' => $this->why($row, $open),
            'now' => $isThere ? Plan::word($this->plan->was->form($who, $place)) : null,
            'gets' => $gets,
            'decided' => $open !== null && (!in_array($form, [Gets::REAL, Gets::HELD], true) || $this->plan->is->isAnswered($who, $place)),
            'preset' => match (true) {
                $row->verdict === 'masked' => self::COVERED,
                $open === null => $class === null ? self::REAL : self::COVERED,
                CallerColumns::storesHeld() => self::HELD,
                default => $personal === null ? self::REAL : self::COVERED,
            },
            'choices' => $choices,
            'nothing' => $nothing,
        ];
    }

    /** @return array{code:string,what:?string,text:string}|null why it is personal, or why somebody has to look */
    private function why(object $row, ?array $open): ?array
    {
        if ($row->verdict !== 'clear') {
            $evidence = json_decode((string)($row->evidence ?? ''), true);
            $lines = [];
            foreach ((array)($evidence['lines'] ?? []) as $line) {
                if (is_array($line) && isset($line['text'])) {
                    $lines[] = ['points' => (int)($line['points'] ?? 0), 'kind' => (string)($line['kind'] ?? 'context'), 'text' => (string)$line['text']];
                }
            }
            $why = Why::of($row, $lines);

            return $why === null ? null : ['code' => $why['code'], 'what' => $why['by'], 'text' => $why['text']];
        }
        if ($open === null) {
            return null;
        }
        $first = ($this->suggestions[(int)$row->service_id] ??= new Suggestions((int)$row->service_id))->of((int)$row->id)[0] ?? null;

        return $first !== null
            ? ['code' => $first['code'], 'what' => $first['what'], 'text' => $first['text']]
            : ['code' => $open['why'], 'what' => ScanVerdict::unchecked($row->evidence), 'text' => 'The scan could not look at enough of its values'];
    }

    /**
     * How to say that the role gets nothing of a column without a settled kind, whoever decides about it later: other
     * than `held`, it waits for nobody. Null where `choices` has it already, or it cannot be stored.
     *
     * @return array{gets:string,format:string,example:?string}|null
     */
    private function nothing(object $row, ?string $personal): ?array
    {
        if (!CallerColumns::storesHeld() || $row->verdict === 'masked' || ($row->verdict === 'clear' && $row->source === 'admin')) {
            return null;
        }
        $held = ColumnFormats::held((string)$row->column_name, $row->db_type ?? null, $row->{ColumnFormats::KEY_KIND} ?? null);

        return ['gets' => Gets::NOTHING, 'format' => $held, 'example' => $this->examples->exampleAs($row, $personal, $held)];
    }

    /**
     * What can be sent as `gets`, each with an example of what comes then.
     *
     * @return list<array{gets:string,format:?string,example:?string}>
     */
    private function choices(object $row, ?string $personal, ?string $like): array
    {
        $type = $row->db_type ?? null;
        $key = $row->{ColumnFormats::KEY_KIND} ?? null;
        $made = ColumnFormats::isNumericKey((string)$row->column_name, $type, $key)
            ? ColumnFormats::sample(ColumnFormats::NUMBER, $type)
            : ColumnFormats::sample('', $type) ?? (($personal ?? $like) === null ? null : Catalog::sample((string)($personal ?? $like)));
        $out = [['gets' => self::REAL, 'format' => null, 'example' => $made === null ? null : (string)$made]];
        $format = $personal === null ? null : ColumnFormats::of($row);
        if ($format !== null) {
            $out[] = ['gets' => self::COVERED, 'format' => $format, 'example' => $this->examples->exampleOf($row, (string)$personal)];
        }
        if ($row->verdict !== 'masked') {
            $held = ColumnFormats::held((string)$row->column_name, $type, $key);
            if (CallerColumns::storesHeld() && ($row->verdict === 'review' || $row->source !== 'admin')) {
                $out[] = ['gets' => self::HELD, 'format' => $held, 'example' => $this->examples->exampleAs($row, $personal, $held)];
            }

            return $out;
        }
        foreach (['null', 'redact'] as $nothing) { // it has a kind: nothing of it is a form it comes in
            if ($format !== $nothing && CallerColumns::storesFormat() && ColumnFormats::allows($row, $nothing)) {
                $out[] = ['gets' => self::FORMAT . $nothing, 'format' => $nothing, 'example' => $this->examples->exampleAs($row, $personal, $nothing)];
                break;
            }
        }

        return $out;
    }
}
