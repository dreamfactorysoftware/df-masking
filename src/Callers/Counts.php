<?php

namespace DreamFactory\Core\Masking\Callers;

use DreamFactory\Core\Masking\Support\AccessRules;
use DreamFactory\Core\Masking\Support\RoleEnforcement;
use DreamFactory\Core\Masking\Support\Subject;
use Illuminate\Support\Facades\Log;

/** How many callers get the real values of a column now: "real for 3 of 5". */
final class Counts
{
    private ?Reach $reach = null;
    private ?Gets $gets = null;
    /** @var list<array> */
    private array $callers = [];
    /** @var array<string,list<array{0:\DreamFactory\Core\Masking\Support\Subject,1:int}>> table => who reads it, how many callers */
    private array $readers = [];
    private bool $failed = false;

    /**
     * Counts the active callers (CallerList) that can read the table.
     *
     * @return array{real:int,total:int,new_keys:string}|null null when it cannot be told
     */
    public function of(object $row, string $service): ?array
    {
        if ($this->failed) {
            return null;
        }
        try {
            if ($this->gets === null) {
                if (!RoleEnforcement::storesCallers()) {
                    $this->failed = true;

                    return null;
                }
                $this->reach = new Reach();
                $this->gets = new Gets(AccessRules::stored(), $this->reach);
                $this->callers = array_values(array_filter(CallerList::all($this->reach), static fn (array $c): bool => $c['active']));
            }
            $place = $this->reach->know($row);
            $real = $total = 0;
            foreach ($this->readersOf((int)$row->service_id, (string)$row->table_name, $service) as [$who, $count]) {
                $total += $count;
                $real += $this->gets->column($who, $place) ? $count : 0;
            }

            return ['real' => $real, 'total' => $total, 'new_keys' => $this->gets->column(Subject::role(null), $place) ? CallerPlan::REAL : CallerPlan::MASKED];
        } catch (\Throwable $e) {
            Log::warning('df-masking: who gets a column could not be counted: ' . $e->getMessage());
            $this->failed = true;

            return null;
        }
    }

    private function readersOf(int $serviceId, string $table, string $service): array
    {
        $at = $serviceId . '|' . $table;
        if (!isset($this->readers[$at])) {
            $out = [];
            foreach ($this->callers as $caller) {
                if (($caller['services'] === null || in_array($service, $caller['services'], true)) && $this->reach->mayRead($caller['subject'], $serviceId, $table)) {
                    $out[$caller['switch']] = [$caller['subject'], ($out[$caller['switch']][1] ?? 0) + 1];
                }
            }
            $this->readers[$at] = array_values($out);
        }

        return $this->readers[$at];
    }
}
