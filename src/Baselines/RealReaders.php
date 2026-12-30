<?php

namespace DreamFactory\Core\Masking\Baselines;

use DreamFactory\Core\Masking\Callers\CallerList;
use DreamFactory\Core\Masking\Callers\Gets;
use DreamFactory\Core\Masking\Callers\Reach;
use DreamFactory\Core\Masking\Callers\Reasons;
use DreamFactory\Core\Masking\Support\AccessRules;
use DreamFactory\Core\Masking\Support\Catalog;
use DreamFactory\Core\Masking\Support\Subject;
use Illuminate\Support\Facades\DB;

/**
 * The active keys, agents and people who get personal columns as they are stored, and for how many of these columns
 * the reason is on record (Callers\Reasons).
 *
 * As the settings work where masking applies (mode On), like the checks of access. Administrators have checks of their
 * own; AI signed in as one is an agent here, where there is an MCP server to sign in to. Columns to review count: they
 * come as they are stored for the same callers, and nobody can give a reason before somebody has decided about them.
 */
final class RealReaders
{
    private const WAYS = [
        CallerList::KEY => Readers::KEY, CallerList::AGENT => Readers::AGENT, CallerList::AI_ADMIN => Readers::AGENT, CallerList::PERSON => Readers::SIGNED_IN,
    ];

    private function __construct()
    {
    }

    /**
     * One entry for each caller who gets at least one; `places` the columns, `open` those without a reason, both by
     * place with the tier of the column.
     *
     * @return list<array{way:string,name:string,role:?string,places:array<string,string>,open:array<string,string>}>
     */
    public static function of(AccessRules $rules, Reach $reach): array
    {
        if ($reach->tables() === []) {
            return [];
        }
        $rules = clone $rules;
        $rules->mode = 'on';
        $gets = new Gets($rules, $reach);
        $reasons = new Reasons($gets, $reach);
        $mcp = null;
        $found = $out = [];
        foreach (CallerList::all($reach) as $caller) {
            $way = self::WAYS[$caller['kind']] ?? null;
            if ($way === null || !$caller['active']) {
                continue;
            }
            if ($caller['kind'] === CallerList::AI_ADMIN && !($mcp ??= DB::table('service')->where('type', 'mcp')->where('is_active', true)->exists())) {
                continue;
            }
            $at = $caller['switch'] . '|' . json_encode($caller['services'], JSON_PARTIAL_OUTPUT_ON_ERROR);
            $found[$at] ??= self::columns($caller['subject'], $caller['services'], $gets, $reach, $reasons);
            if ($found[$at]['places'] !== []) {
                $out[] = ['way' => $way, 'name' => $caller['name'], 'role' => $caller['role_id'] === null ? null : $reach->roleName($caller['role_id'])] + $found[$at];
            }
        }

        return $out;
    }

    /** @return array{places:array<string,string>,open:array<string,string>} */
    private static function columns(Subject $who, ?array $services, Gets $gets, Reach $reach, Reasons $reasons): array
    {
        $out = ['places' => [], 'open' => []];
        foreach ($who->admin ? $reach->tables() : $reach->ofRole((int)$who->roleId) as $table) {
            if ($services !== null && !in_array($table['service'], $services, true)) {
                continue;
            }
            foreach ($table['columns'] as $column) {
                // Of administrators where a grant decides, those who have one count.
                if (!$gets->anybody($who, $column->place)) {
                    continue;
                }
                $out['places'][$column->place] = $column->tier;
                if (!$reasons->has($who, $column->place)) {
                    $out['open'][$column->place] = $column->tier;
                }
            }
        }

        return $out;
    }

    /** @param array<string,string> $places of an entry */
    public static function restricted(array $places): int
    {
        return count(array_keys($places, Catalog::TIER_RESTRICTED, true));
    }

    /**
     * How many callers and different columns some entries stand for.
     *
     * @param list<array> $entries
     * @return array{callers:int,columns:int}
     */
    public static function count(array $entries, string $what = 'places'): array
    {
        $entries = array_filter($entries, static fn (array $one): bool => $one[$what] !== []);
        $places = [];
        foreach ($entries as $one) {
            $places += $one[$what];
        }

        return ['callers' => count($entries), 'columns' => count($places)];
    }
}
