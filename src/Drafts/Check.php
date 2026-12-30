<?php

namespace DreamFactory\Core\Masking\Drafts;

use DreamFactory\Core\Masking\Callers\CallerPlan;
use DreamFactory\Core\Masking\Callers\FirstDefaults;
use DreamFactory\Core\Masking\Callers\Gets;
use DreamFactory\Core\Masking\Callers\LaterColumns;
use DreamFactory\Core\Masking\Callers\Reach;
use DreamFactory\Core\Masking\Resources\Handlers\CallersHandler;
use DreamFactory\Core\Masking\Resources\Handlers\RehearsalHandler;
use DreamFactory\Core\Masking\Support\Caller;
use DreamFactory\Core\Masking\Support\CallerColumns;

/**
 * What Data Masking says of a draft (POST system/rule_draft/check): how calls of the roles that exist would end, what the
 * roles that are still to be made would get, and where records could not be added any more. Stores nothing.
 */
final class Check
{
    /** Most columns listed of roles that are still to be made. */
    private const MOST = 2000;

    private const POST = 2;

    private function __construct()
    {
    }

    /**
     * @param array $draft with `brief`: without the rehearsal, which counts for nothing in `seen`
     * @param array<string,?int> $roles
     * @return array{rehearsal:?array,new_roles:list<array>,more:int,columns:list<array>,more_columns:int,moved:list<array>,blocks:list<array>,later?:list<array>,seen:string,missing:list<string>,needs:list<string>}
     * @throws \DreamFactory\Core\Exceptions\RestException
     */
    public static function of(array $draft, array $roles): array
    {
        FirstDefaults::ensure(); // what a new key gets is part of the answer
        $plan = new Plan($draft, $roles);
        $forms = self::forms($plan);
        $blocks = self::blocks($plan);
        $missing = $plan->missing();
        $gives = self::gives($plan);
        $new = self::newRoles($plan);
        $moved = Others::of($plan);
        $columns = empty($draft['brief']) ? Columns::of($plan, self::MOST) : ['columns' => [], 'more' => 0];
        $rehearsal = null;
        if (empty($draft['brief']) && $missing === []) {
            $body = Plan::body($draft, $roles);
            $access = [];
            foreach ($roles as $ref => $id) {
                if ($id !== null && isset($draft['rights'][$ref])) {
                    $access[] = ['id' => $id, 'access' => array_values($draft['rights'][$ref])];
                }
            }
            $rehearsal = (new RehearsalHandler())->draft($body['changes'] === [] ? [] : ['callers' => $body], $access);
        }

        return [
            'rehearsal' => $rehearsal,
            'new_roles' => $new['roles'],
            'more' => $new['more'],
            'columns' => $columns['columns'],
            'more_columns' => $columns['more'],
            'moved' => $moved,
            'blocks' => $blocks,
            'seen' => hash('sha256', (string)json_encode([$forms, self::answers($plan), $blocks], JSON_INVALID_UTF8_SUBSTITUTE)),
            'missing' => $missing,
            'needs' => $gives && !Caller::current()->isSuperAdmin() ? ['super_admin'] : [],
        ] + (empty($draft['brief']) && LaterColumns::available() ? ['later' => self::later($plan)] : []);
    }

    /**
     * How a personal column that is added later would come, for each role of which that can be said. `like` is a
     * personal column that comes as stored already.
     *
     * @return list<array{role:string,gets:string,like:?array{service:string,table:string,column:string}}>
     */
    private static function later(Plan $plan): array
    {
        $out = [];
        foreach ($plan->who as $ref => $who) {
            $comes = LaterColumns::whatComes($who, $plan->is, $plan->reachIs);
            if ($comes === null) {
                continue;
            }
            $like = null;
            if ($comes['like'] !== null) {
                [$service, $table, $column] = CallerColumns::parts($comes['like']);
                $like = ['service' => (string)$plan->reachIs->serviceName($service), 'table' => $table, 'column' => $column];
            }
            $out[] = ['role' => (string)$ref, 'gets' => Plan::word($comes['gets']), 'like' => $like];
        }

        return $out;
    }

    /** @return array<string,array<string,string>> ref => column => what the role gets of it then, in the tables it may read */
    private static function forms(Plan $plan): array
    {
        $out = [];
        foreach ($plan->who as $ref => $who) {
            foreach ($plan->tables($ref, $plan->reachIs) as $table) {
                if ($plan->reachIs->mayRead($who, $table['service_id'], $table['table'])) {
                    foreach ($table['places'] as $place) {
                        $out[$ref][$plan->reachIs->id($place)] = $plan->is->form($who, $place) . ' ' . $plan->is->formatOf($who, $place);
                    }
                }
            }
        }

        return $out;
    }

    /** @return array<string,list<string>> ref => columns that were settled for the role */
    private static function answers(Plan $plan): array
    {
        $out = [];
        foreach ($plan->who as $ref => $who) {
            foreach ($plan->is->places($who) as $place) {
                if ($plan->is->isAnswered($who, $place)) {
                    $out[$ref][] = $plan->reachIs->id($place);
                }
            }
        }

        return $out;
    }

    /** Somebody gets a column real that comes otherwise now, whether the role may read the table or not. */
    private static function gives(Plan $plan): bool
    {
        if (CallersHandler::settlesReal($plan->was->rules, $plan->is->rules, $plan->changes, $plan->reachIs)) {
            return true;
        }
        $all = [...array_values($plan->who), ...array_map(static fn (array $change) => $change['caller']['subject'], $plan->changes)];
        foreach ($all as $who) {
            foreach (array_unique([...$plan->was->places($who), ...$plan->is->places($who)]) as $place) {
                if ($plan->is->column($who, $place) && !$plan->was->column($who, $place)) {
                    return true;
                }
            }
        }

        return false;
    }

    /** @return array{roles:list<array>,more:int} */
    private static function newRoles(Plan $plan): array
    {
        $roles = [];
        $left = self::MOST;
        $more = 0;
        $handler = new CallersHandler();
        foreach ($plan->who as $ref => $who) {
            if ($plan->roles[$ref] !== null) {
                continue;
            }
            $columns = [];
            foreach ($plan->tables($ref, $plan->reachIs) as $table) {
                if (!$plan->reachIs->mayRead($who, $table['service_id'], $table['table'])) {
                    continue;
                }
                foreach ($table['places'] as $place) {
                    if ($left-- <= 0) {
                        $more++;
                        continue;
                    }
                    $row = $plan->reachIs->column($place);
                    $form = $plan->is->form($who, $place);
                    $own = $form === Gets::HELD || str_starts_with($form, Gets::FORMAT) ? $plan->is->formatOf($who, $place) : null;
                    $as = $handler->column($row, $row->sensitive ? $row->class : $plan->is->classOf($who, $place), $form === Gets::REAL ? CallerPlan::REAL : CallerPlan::MASKED, false, $own);
                    $columns[] = ['service' => $table['service'], 'table' => $table['table'], 'column' => $as['name'], 'class' => $as['class'], 'gets' => Plan::word($form),
                        'format' => $as['format'], 'example' => $as['example']];
                }
            }
            $roles[] = ['role' => $ref, 'from' => 'worked_out', 'columns' => $columns];
        }

        return ['roles' => $roles, 'more' => $more];
    }

    /**
     * Tables a role could add records to and not any more, because columns come covered that its new records would need.
     *
     * @return list<array{role:string,service:string,table:string,code:string,columns:int}>
     */
    private static function blocks(Plan $plan): array
    {
        $out = [];
        foreach ($plan->who as $ref => $who) {
            foreach ($plan->tables($ref, $plan->reachIs) as $table) {
                $now = $plan->roles[$ref] === null ? 0 : self::covered($plan->was, $plan->reachWas, $who, $table);
                $then = self::covered($plan->is, $plan->reachIs, $who, $table);
                if ($then > 0 && $now === 0) {
                    $out[] = ['role' => $ref, 'service' => $table['service'], 'table' => $table['table'], 'code' => 'create_while_covered', 'columns' => $then];
                }
            }
        }

        return $out;
    }

    /** How many columns come covered of a table the role may add records to; 0 where it may not. */
    private static function covered(Gets $gets, Reach $reach, $who, array $table): int
    {
        $may = Reach::allows($reach->accessOf((int)$who->roleId), $table['service_id'], '_table/' . $table['table']);

        return ($may & self::POST) === 0 ? 0 : count(array_filter($table['places'], static fn (string $place): bool => $gets->form($who, $place) !== Gets::REAL));
    }
}
