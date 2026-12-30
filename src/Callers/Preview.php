<?php

namespace DreamFactory\Core\Masking\Callers;

use DreamFactory\Core\Masking\Baselines\RequestLog;
use DreamFactory\Core\Masking\Support\CallerColumns;
use DreamFactory\Core\Masking\Support\Catalog;
use DreamFactory\Core\Masking\Support\Subject;
use DreamFactory\Core\Masking\Support\Time;

/**
 * What a PATCH of callers would change for the callers it names: every column with what it gets now
 * and then, what it did with that column lately, and what stops working. Strictest kinds first.
 */
final class Preview
{
    /** Most columns listed for one caller. */
    private const MOST = 1000;

    /** Most callers nobody named whose calls are looked up. */
    private const MOST_ALSO = 25;

    /** One time for all callers. */
    private readonly int $until;

    public function __construct(private readonly Reach $reach, private readonly array $callers, private readonly Gets $was, private readonly Gets $is)
    {
        $this->until = time();
    }

    /**
     * @param array $plan CallersHandler::plan()
     * @param \Closure(object,?string,?string):array $mask column, class, and the format where it is not that of the column => format and example
     */
    public function of(array $plan, \Closure $mask): array
    {
        $named = [];
        foreach ($plan['changes'] as $change) {
            $named[$change['caller']['kind'] . '|' . $change['caller']['id']] = $change;
        }
        if ($named === []) { // a `previous`: whoever it changes
            foreach ($plan['moved'] as $moved) {
                $named[$moved['caller']['kind'] . '|' . $moved['caller']['id']] = ['caller' => $moved['caller'], 'values' => null, 'columns' => []];
            }
        }
        $out = [];
        foreach ($this->callers as $caller) {
            $change = $named[$caller['kind'] . '|' . $caller['id']] ?? null;
            if ($change !== null) {
                $out[] = $this->caller($caller, $change, $mask);
            }
        }

        return ['callers' => $out, 'calls_days' => RecentCalls::DAYS, 'stored_data_changes' => false, 'can_undo' => true]
            + ['calls_from' => Time::iso($this->until - RecentCalls::DAYS * 86400), 'calls_since' => RequestLog::starts()];
    }

    /**
     * The same about callers nobody named and who change as well: `also_changed` of the answer, each with
     * its columns as `callers` has them, in `detail`; null for those after the first ones.
     *
     * @param list<array> $also CallersHandler::alsoChanged()
     */
    public function also(array $also, \Closure $mask): array
    {
        $callers = [];
        foreach ($this->callers as $caller) {
            $callers[$caller['kind'] . '|' . $caller['id']] = $caller;
        }
        $left = self::MOST_ALSO;
        foreach ($also as $i => $one) {
            $caller = $callers[$one['kind'] . '|' . $one['id']] ?? null;
            $also[$i]['detail'] = $caller === null || $left-- <= 0 ? null
                : array_diff_key($this->caller($caller, ['caller' => $caller, 'values' => null, 'columns' => []], $mask), ['kind' => 1, 'id' => 1, 'name' => 1]);
        }

        return $also;
    }

    private function caller(array $caller, array $change, \Closure $mask): array
    {
        $who = $caller['subject'];
        $places = [];
        foreach ($who->admin ? $this->reach->tables() : $this->reach->ofRole((int)$who->roleId) as $table) {
            foreach ($table['columns'] as $row) {
                $places[$row->place] = true;
            }
        }
        foreach ([...$this->was->places($who), ...$this->is->places($who), ...array_keys($change['columns'])] as $place) {
            $places[(string)$place] = true;
        }
        $places = array_map('strval', array_keys($places));
        $this->reach->load($places);

        $columns = [];
        $order = array_flip(Catalog::ids());
        foreach ($places as $place) {
            $row = $this->reach->column($place);
            [$service, $table] = CallerColumns::parts($place);
            if ($row === null || !$this->offers($caller, $service) || !$this->reach->mayRead($who, $service, $table)) {
                continue;
            }
            $changes = Gets::changeOfForm($this->was, $this->is, $who, $place);
            if ($changes === null && !array_key_exists($place, $change['columns'])) {
                continue;
            }
            [$now, $then] = $changes ?? [$this->was->form($who, $place), $this->is->form($who, $place)];
            $class = $row->sensitive ? $row->class : $this->is->classOf($who, $place) ?? $this->was->classOf($who, $place);
            $columns[] = [$order[$class ?? ''] ?? -1, $this->reach->id($place), $place, $row, $class, $now, $then];
        }
        usort($columns, static fn (array $a, array $b): int => [$a[0], $a[1]] <=> [$b[0], $b[1]]);

        $calls = $columns === [] ? null : new RecentCalls($caller, $this->until);
        $wire = [];
        foreach (array_slice($columns, 0, self::MOST) as [, , $place, $row, $class, $now, $then]) {
            $service = (string)$this->reach->serviceName((int)$row->service_id);
            $did = $calls->of($service, $row);
            // As it is masked then, or as it is now where it comes as it is stored then.
            $as = $then === Gets::REAL ? $now : $then;
            $own = $as === Gets::HELD || str_starts_with($as, Gets::FORMAT);
            $shown = $mask($row, $class, $own ? $this->is->formatFor($place, $as, $class) : null);
            $wire[] = [
                'service' => $service,
                'table' => (string)$row->table_name,
                'column' => (string)$row->column_name,
                'class' => Catalog::has($class) ? (string)$class : null,
                'now' => self::word($now),
                'then' => self::word($then),
            ] + $shown + (str_starts_with($now, Gets::FORMAT) || str_starts_with($then, Gets::FORMAT) ? [
                'format_now' => $this->was->formatFor($place, $now, $class), 'format_then' => $this->is->formatFor($place, $then, $class),
            ] : []) + [
                'named' => array_key_exists($place, $change['columns']),
                'for_link' => $this->forLink($who, $place, $change),
                'calls' => $did,
                'masked_as' => $shown['format'] === null ? null : RecentCalls::masked((string)$row->column_name, $shown['format'], $as === Gets::NOTHING),
                'stops' => $now === Gets::REAL && $then !== Gets::REAL
                    ? RecentCalls::stops((string)$row->column_name, in_array($then, [Gets::HELD, Gets::NOTHING], true) ? Catalog::TIER_RESTRICTED : Catalog::tierOf((string)$class), $did) : [],
            ];
        }

        return [
            'kind' => $caller['kind'],
            'id' => $caller['id'],
            'name' => $caller['name'],
            'values' => ['now' => $this->whole($this->was, $who), 'then' => $this->whole($this->is, $who)],
            'columns' => $wire,
            'more' => max(0, count($columns) - self::MOST),
            'links' => $this->links($caller, $change, array_column($columns, 2)),
            'calls_known' => $calls?->known() ?? false,
        ];
    }

    /** Keys that name the same record, among them one that changes: all of them the caller can read. */
    private function links(array $caller, array $change, array $changed): array
    {
        $out = [];
        $seen = [];
        foreach ($changed as $place) {
            $group = $this->reach->linkedWith($place);
            if (isset($seen[$group[0]])) {
                continue;
            }
            $seen[$group[0]] = true;
            $columns = [];
            $asked = false;
            foreach ($group as $one) {
                [$service, $table, $column] = CallerColumns::parts($one);
                if ($this->offers($caller, $service) && $this->reach->mayRead($caller['subject'], $service, $table)) {
                    $asked = $asked || $this->forLink($caller['subject'], $one, $change);
                    $columns[] = ['service' => $this->reach->serviceName($service), 'table' => $table, 'column' => $column, 'then' => self::word($this->is->form($caller['subject'], $one))];
                }
            }
            if (count($columns) > 1) {
                $then = array_unique(array_column($columns, 'then'));
                $then = in_array(CallerPlan::REAL, $then, true) || count($then) < 2 ? $then : [CallerPlan::MASKED]; // held and masked are alike
                $out[] = ['columns' => $columns, 'then' => count($then) === 1 ? $then[0] : 'mixed', 'ask' => CallerColumns::stored() && ($asked || count($then) > 1)];
            }
        }

        return $out;
    }

    /** Changes with a linked key only: nobody named it, and it is not what the caller gets as a whole. */
    private function forLink(Subject $who, string $place, array $change): bool
    {
        if (array_key_exists($place, $change['columns']) || count($this->reach->linkedWith($place)) < 2) {
            return false;
        }
        $own = $this->is->rules->columns[$who->key()][$place] ?? null;

        return $own !== null && $own !== ($this->was->rules->columns[$who->key()][$place] ?? null);
    }

    private function offers(array $caller, int $service): bool
    {
        return $caller['services'] === null || in_array($this->reach->serviceName($service), $caller['services'], true);
    }

    private function whole(Gets $gets, Subject $who): string
    {
        return match (CallerPlan::profile($gets->rules, $who)) {
            'masked' => CallerPlan::MASKED,
            'mixed' => $gets->general($who, null) ? CallerPlan::REAL : CallerPlan::MASKED,
            default => CallerPlan::REAL,
        };
    }

    /** real, masked or held */
    private static function word(string $form): string
    {
        return str_starts_with($form, Gets::FORMAT) ? CallerPlan::MASKED : $form;
    }
}
