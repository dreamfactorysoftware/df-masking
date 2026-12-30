<?php

namespace DreamFactory\Core\Masking\Sheet;

use DreamFactory\Core\Masking\Callers\Reach;
use DreamFactory\Core\Masking\Support\CallerColumns;
use DreamFactory\Core\Masking\Support\Subject;
use DreamFactory\Core\Masking\Support\Tables;
use DreamFactory\Core\System\Components\Contacts;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;

/**
 * What people said about data, for the data sheet: who decides, what was asked, every yes and the hours. Read from the
 * tables; as long as one is not there, nothing was said.
 *
 * `places` in these tables is a JSON list of columns of the API, each as ["claim", "email"], {"table": "claim",
 * "column": "email"} or "claim.email".
 */
final class Said
{
    /** @param array<int,string> $names service id => name of the APIs the sheet is about */
    public function __construct(private readonly array $names, private readonly Reach $reach, private readonly Kinds $kinds)
    {
    }

    /**
     * @param list<string>|null $who only of these callers
     * @return list<array>
     */
    public function yes(?array $who): array
    {
        if ($this->names === [] || !Schema::hasTable(Tables::YES)) {
            return [];
        }
        $out = [];
        foreach (DB::table(Tables::YES)->whereNull('ended_at')->whereIn('service_id', array_keys($this->names))
            ->when($who !== null, static fn ($q) => $q->whereIn('who', $who))
            ->orderBy('id')->get(['id', 'who', 'service_id', 'class', 'answer', 'why', 'by_name', 'said_on', 'until', 'places']) as $row) {
            $places = self::places((int)$row->service_id, $row->places);
            [$since, $so] = $this->compared($row, $places);
            $out[] = [
                'id' => (int)$row->id, 'who' => (string)$row->who, 'service' => $this->names[(int)$row->service_id], 'kind' => Kinds::name($row->class),
                'answer' => (string)$row->answer, 'why' => $row->why, 'columns' => count($places), 'found_since' => $since,
                'by' => (string)$row->by_name, 'said_on' => $row->said_on, 'until' => $row->until, 'still_so' => $so,
            ];
        }

        return $out;
    }

    /** @return array{0:int,1:bool} columns of the kind that were found since, and whether the others still come as it was said */
    private function compared(object $row, array $places): array
    {
        $subject = Subject::fromKey((string)$row->who);
        if ($subject === null) {
            return [0, false];
        }
        $this->reach->load($places);
        $since = 0;
        foreach ($this->reach->tables() as $table) {
            if ($table['service_id'] === (int)$row->service_id && $this->reach->mayRead($subject, $table['service_id'], $table['table'])) {
                $since += count(array_filter($table['columns'], static fn (object $c): bool => $c->class === $row->class && $c->verdict === 'masked' && !in_array($c->place, $places, true)));
            }
        }
        foreach ($places as $place) {
            $column = $this->reach->column($place);
            if ($column === null) {
                continue; // it is gone
            }
            $real = !$column->sensitive || $this->kinds->isReal($subject, $column);
            $format = str_starts_with((string)$row->answer, 'format:') ? substr((string)$row->answer, 7) : null;
            if ($real !== ($row->answer === 'real') || (!$real && $format !== null && !in_array($this->kinds->formatOf($subject, $place), [null, $format], true))) {
                return [$since, false];
            }
        }

        return [$since, true];
    }

    /**
     * Real values for some hours that have not ended.
     *
     * @param list<string>|null $who only of these callers
     */
    public function hours(?array $who): array
    {
        if ($this->names === [] || !Schema::hasTable(Tables::CALLER_HOURS)) {
            return [];
        }

        return DB::table(Tables::CALLER_HOURS)->whereNull('ended_at')->where('ends_at', '>', gmdate('Y-m-d H:i:s', now()->getTimestamp()))
            ->whereIn('service_id', array_keys($this->names))->when($who !== null, static fn ($q) => $q->whereIn('who', $who))
            ->orderBy('ends_at')->orderBy('id')->get(['id', 'who', 'service_id', 'ends_at'])
            ->map(fn (object $row): array => [
                'id' => (int)$row->id, 'who' => (string)$row->who, 'service' => $this->names[(int)$row->service_id], 'ends_at' => self::utc($row->ends_at),
            ])->all();
    }

    /** @return array<int,list<array{contact_id:int,name:string,deputy:?string}>> by API */
    public static function deciders(): array
    {
        $out = [];
        if (Schema::hasTable(Tables::DECIDER) && Schema::hasTable(Contacts::TABLE)) {
            foreach (DB::table(Tables::DECIDER . ' as d')->join(Contacts::TABLE . ' as c', 'c.id', '=', 'd.contact_id')
                ->leftJoin(Contacts::TABLE . ' as s', static fn ($join) => $join->on('s.id', '=', 'c.deputy_id')->whereNull('s.removed_at'))
                ->whereNull('c.removed_at')->orderBy('d.id')->get(['d.service_id', 'c.id', 'c.name', 's.name as deputy']) as $row) {
                $out[(int)$row->service_id][] = ['contact_id' => (int)$row->id, 'name' => (string)$row->name, 'deputy' => $row->deputy];
            }
        }

        return $out;
    }

    /** @return array<int,int> open questions by API */
    public static function asked(): array
    {
        return !Schema::hasTable(Tables::QUESTION) ? [] : DB::table(Tables::QUESTION)->where('state', 'open')->where('answer_by', '>=', gmdate('Y-m-d H:i:s', now()->getTimestamp()))->groupBy('service_id')
            ->get(['service_id', DB::raw('COUNT(*) as n')])->mapWithKeys(static fn (object $row): array => [(int)$row->service_id => (int)$row->n])->all();
    }

    /** @return list<string> */
    public static function places(int $service, mixed $stored): array
    {
        $out = [];
        foreach ((array)json_decode((string)$stored, true) as $one) {
            $one = is_string($one) ? [substr($one, 0, (int)strrpos($one, '.')), substr($one, (int)strrpos($one, '.') + 1)] : (array)$one;
            $table = $one['table'] ?? $one[0] ?? null;
            $column = $one['column'] ?? $one[1] ?? null;
            if (is_string($table) && is_string($column)) {
                $out[] = CallerColumns::place($service, $table, $column);
            }
        }

        return $out;
    }

    /** Kept in UTC; some databases return fractions of a second. */
    private static function utc(mixed $value): string
    {
        return strtr(substr((string)$value, 0, 19), [' ' => 'T']) . 'Z';
    }
}
