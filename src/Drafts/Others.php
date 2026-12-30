<?php

namespace DreamFactory\Core\Masking\Drafts;

use DreamFactory\Core\Masking\Callers\CallerList;
use DreamFactory\Core\Masking\Callers\Gets;
use DreamFactory\Core\Masking\Support\CallerColumns;
use DreamFactory\Core\Masking\Support\Subject;

/**
 * Everybody who gets a column otherwise with a draft than now, in tables they can read before and after: whoever has a
 * role of the draft, or a key the draft gives another role. Tables somebody can read only then, or no more, are not in it.
 */
final class Others
{
    private function __construct()
    {
    }

    /**
     * @return list<array{caller:string,name:string,of:?string,columns:list<array{service:string,table:string,column:string,was:string,is:string}>}>
     *         `caller`: key:13, agent:9, chat:7, person:<user>:<role> or mcp:...; `of`: the key an AI client uses
     */
    public static function of(Plan $plan): array
    {
        $refs = $moves = [];
        foreach ($plan->roles as $ref => $id) {
            if ($id !== null) {
                $refs[$id] = (string)$ref;
            }
        }
        foreach ($plan->draft['keys'] ?? [] as $key) {
            if ($key['id'] !== null && $key['role'] !== null) {
                $moves[$key['id']] = $key['role'];
            }
        }
        $out = [];
        foreach (CallerList::all($plan->reachWas) as $caller) {
            if (!$caller['active'] || $caller['role_id'] === null) {
                continue;
            }
            $app = $caller['app_id'] ?? (preg_match('/^mcp:\d+:key:(\d+)$/D', $caller['id'], $m) === 1 ? (int)$m[1] : null);
            $ref = $moves[(int)$app] ?? $refs[$caller['role_id']] ?? null;
            if ($ref === null) {
                continue;
            }
            $columns = self::columns($plan, $caller, Subject::role($plan->who[$ref]->roleId, $caller['subject']->ai));
            if ($columns !== []) {
                $out[] = [
                    'caller' => in_array($caller['kind'], [CallerList::KEY, CallerList::PERSON], true) ? $caller['kind'] . ':' . $caller['id'] : $caller['id'],
                    'name' => $caller['name'], 'of' => $caller['kind'] === CallerList::AGENT && $caller['app_id'] === null && $app !== null ? 'key:' . $app : null,
                    'columns' => $columns,
                ];
            }
        }

        return $out;
    }

    /** @return list<array{service:string,table:string,column:string,was:string,is:string}> */
    private static function columns(Plan $plan, array $caller, Subject $then): array
    {
        $now = $caller['subject'];
        $places = array_unique([
            ...array_merge([], ...array_map(static fn (array $table): array => array_column($table['columns'], 'place'), $plan->reachIs->tables())),
            ...$plan->was->places($now), ...$plan->is->places($then),
        ]);
        $plan->reachWas->load($places);
        $plan->reachIs->load($places);
        $out = [];
        foreach ($places as $place) {
            [$service, $table, $column] = CallerColumns::parts($place);
            $name = $plan->reachIs->serviceName($service);
            if ($name === null || $plan->reachIs->column($place) === null || ($caller['services'] !== null && !in_array($name, $caller['services'], true))
                || !$plan->reachWas->mayRead($now, $service, $table) || !$plan->reachIs->mayRead($then, $service, $table)) {
                continue;
            }
            [$was, $is] = [$plan->was->form($now, $place), $plan->is->form($then, $place)];
            if ($was !== $is) {
                $out[] = ['service' => $name, 'table' => $table, 'column' => $column, 'was' => Plan::word($was), 'is' => Plan::word($is)];
            }
        }

        return $out;
    }
}
