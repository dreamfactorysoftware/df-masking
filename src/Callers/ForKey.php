<?php

namespace DreamFactory\Core\Masking\Callers;

use DreamFactory\Core\Masking\Support\AccessRules;
use DreamFactory\Core\Masking\Support\CallerColumns;
use DreamFactory\Core\Masking\Support\ColumnFormats;
use DreamFactory\Core\Masking\Support\ColumnGroups;
use DreamFactory\Core\Masking\Support\Subject;

/**
 * What somebody who gets a key of a role has to know about the columns of some tables, by name:
 *
 *  - covered: they come masked;
 *  - waiting: nobody has decided about them, and until then they come masked or empty;
 *  - held: those of `waiting` that are held back for this role;
 *  - nothing: those of `covered` nothing comes of, because somebody chose so for this role, or because its form leaves nothing.
 *
 * A column that comes as it is stored is in none of them, also when somebody still has to decide about it.
 */
final class ForKey
{
    private function __construct()
    {
    }

    /**
     * @param array<array-key,array{service_id:int,service:string,table:string}> $tables
     * @return array<array-key,array{covered:list<string>,waiting:list<string>,held:list<string>,nothing:list<string>}> by the keys of $tables
     */
    public static function of(int $roleId, array $tables): array
    {
        $who = Subject::role($roleId);
        $rules = AccessRules::stored();
        $services = $out = [];
        foreach ($tables as $key => $table) {
            $out[$key] = ['covered' => [], 'waiting' => [], 'held' => [], 'nothing' => []];
            $reach = $services[$table['service']] ??= new Reach($table['service']);
            $name = $reach->serviceName((int)$table['service_id']);
            if ($name === null) {
                continue; // Data Masking does not cover it
            }
            $service = [(int)$table['service_id'] => $name];
            $places = array_column(ColumnGroups::toDecide($service, $table['table']), 'place');
            $undecided = array_flip($places);
            foreach ($reach->tables() as $one) {
                if ($one['table'] === $table['table']) {
                    array_push($places, ...array_column($one['columns'], 'place'));
                }
            }
            $gets = new Gets($rules, $reach);
            foreach ($gets->places($who) as $place) {
                if (array_slice(CallerColumns::parts($place), 0, 2) === [(int)$table['service_id'], (string)$table['table']]) {
                    $places[] = $place;
                }
            }
            foreach (array_unique($places) as $place) {
                $form = $reach->column($place) === null ? Gets::REAL : $gets->form($who, $place);
                if ($form === Gets::REAL) {
                    continue;
                }
                $column = CallerColumns::parts($place)[2];
                $out[$key][$form !== Gets::NOTHING && (isset($undecided[$place]) || $form === Gets::HELD) ? 'waiting' : 'covered'][] = $column;
                if ($form === Gets::HELD) {
                    $out[$key]['held'][] = $column;
                }
                // A key comes as another number, also where nothing of it was chosen.
                $format = $gets->formatOf($who, $place);
                if ($form !== Gets::HELD && $format !== ColumnFormats::NUMBER && ($form === Gets::NOTHING || ColumnFormats::leavesNothing($format, $reach->column($place)->db_type ?? null))) {
                    $out[$key]['nothing'][] = $column;
                }
            }
        }

        return $out;
    }
}
