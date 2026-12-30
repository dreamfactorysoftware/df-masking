<?php

namespace DreamFactory\Core\Masking\Decisions;

use DreamFactory\Core\Exceptions\RestException;
use DreamFactory\Core\Masking\Support\Tables;
use DreamFactory\Core\System\Components\ChangeLog;
use DreamFactory\Core\System\Components\Contacts;
use DreamFactory\Core\System\Components\RuleError;
use Illuminate\Support\Facades\DB;

/**
 * Who decides about the data of an API: people of system/contact, with an account or without. Of several each may
 * answer alone. Nobody named: the administrators decide.
 */
final class Deciders
{
    private const MOST = 20;

    /**
     * PUT data_decision/decider {service, contact_ids}
     *
     * @throws RestException
     */
    public static function name(array $given): array
    {
        Who::requireSuperAdmin('Only the super admin can say who decides: their answers can give real values.');
        $columns = new Columns();
        [$service, $name] = $columns->service($given['service'] ?? null);
        $ids = $given['contact_ids'] ?? null;
        if (!is_array($ids) || !array_is_list($ids) || array_filter($ids, static fn (mixed $id): bool => !is_int($id) || $id < 1) !== [] || count($ids) > self::MOST) {
            throw RuleError::of(400, 'contact_ids', "'contact_ids' is a list of up to " . self::MOST . ' ids of contacts.');
        }
        $ids = array_values(array_unique($ids));

        return DB::transaction(static function () use ($service, $name, $ids): array {
            $people = DB::table(Contacts::TABLE)->whereIn('id', $ids)->whereNull('removed_at')->pluck('name', 'id')->all();
            foreach ($ids as $id) {
                isset($people[$id]) || throw RuleError::of(404, 'contact', "There is no contact $id.");
            }
            $before = self::of([$service => $name])[$service] ?? [];
            DB::table(Tables::DECIDER)->where('service_id', $service)->whereNotIn('contact_id', $ids ?: [0])->delete();
            $had = array_map('intval', DB::table(Tables::DECIDER)->where('service_id', $service)->pluck('contact_id')->all());
            foreach (array_diff($ids, $had) as $id) {
                DB::table(Tables::DECIDER)->insert(['service_id' => $service, 'contact_id' => $id, 'named_by_id' => Who::id(), 'named_at' => Clock::now()]);
            }
            $after = self::of([$service => $name])[$service] ?? [];
            $names = static fn (array $of): ?string => implode(', ', array_column($of, 'name')) ?: null;
            if ($names($before) !== $names($after)) {
                ChangeLog::record('decision', "decider:$service", $name, ChangeLog::CHANGED, [['field' => 'deciders', 'old' => $names($before), 'new' => $names($after)]]);
            }

            return ['service' => $name, 'deciders' => $after];
        });
    }

    /**
     * @param array<int,string> $services id => name
     * @return array<int,list<array{contact_id:int,name:string,deputy:?string}>>
     */
    public static function of(array $services): array
    {
        $out = [];
        foreach (DB::table(Tables::DECIDER . ' as d')->join(Contacts::TABLE . ' as c', 'c.id', '=', 'd.contact_id')
            ->leftJoin(Contacts::TABLE . ' as s', static fn ($join) => $join->on('s.id', '=', 'c.deputy_id')->whereNull('s.removed_at'))
            ->whereNull('c.removed_at')->orderBy('d.id')->get(['d.service_id', 'c.id', 'c.name', 's.name as deputy']) as $row) {
            if (isset($services[(int)$row->service_id])) {
                $out[(int)$row->service_id][] = ['contact_id' => (int)$row->id, 'name' => (string)$row->name, 'deputy' => $row->deputy];
            }
        }

        return $out;
    }

    /** Somebody who decides about an API and is still there; null when they do not. */
    public static function person(int $service, int $contact): ?object
    {
        return DB::table(Tables::DECIDER)->where('service_id', $service)->where('contact_id', $contact)->exists() ? self::contact($contact) : null;
    }

    /** @return object|null id, name, email, deputy_id */
    public static function contact(?int $id): ?object
    {
        return $id === null ? null : DB::table(Contacts::TABLE)->where('id', $id)->whereNull('removed_at')->first(['id', 'name', 'email', 'deputy_id']);
    }

    /** Whether somebody may answer what this person was asked: they themselves, or who stands in for them now. */
    public static function mayAnswerFor(object $person, int $contact): bool
    {
        return (int)$person->id === $contact || ($person->deputy_id !== null && (int)$person->deputy_id === $contact && self::contact($contact) !== null);
    }

    private function __construct()
    {
    }
}
