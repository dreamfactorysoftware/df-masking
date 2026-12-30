<?php

namespace DreamFactory\Core\Masking\Drafts;

use DreamFactory\Core\Masking\Callers\CallerList;
use DreamFactory\Core\Masking\Callers\Reach;
use DreamFactory\Core\Masking\Resources\Handlers\CallersHandler;
use DreamFactory\Core\Masking\Support\Access;
use DreamFactory\Core\Masking\Support\CallerColumns;
use DreamFactory\Core\Masking\Support\PolicyVersion;
use DreamFactory\Core\Masking\Support\Settings;

/**
 * The part of a draft that is about data (POST system/rule_draft/apply): the change PATCH data_masking/callers would
 * make, by the same person and with the same checks, within the transaction of the draft.
 */
final class Apply
{
    /** Keeps why somebody gets real values, and until when. */
    private const YES = 'DreamFactory\\Core\\Masking\\Decisions\\YesRecords';

    private function __construct()
    {
    }

    /**
     * @param array<string,int> $roles
     * @return \Closure|null to be run when the transaction has ended, whichever way
     * @throws \DreamFactory\Core\Exceptions\RestException
     */
    public static function of(array $draft, array $roles): ?\Closure
    {
        $body = Plan::body($draft, $roles);
        if ($body['changes'] === []) {
            return null;
        }
        try {
            (new CallersHandler())->patch($body);
            self::reasons($draft, $roles);
        } catch (\Throwable $e) {
            self::refresh();
            throw $e;
        }

        // A call in between may have kept the settings from before under the number of now.
        return self::refresh(...);
    }

    private static function refresh(): void
    {
        Settings::flush();
        PolicyVersion::bump();
        Access::forget();
        CallerColumns::forget();
    }

    /** One record for each role, API and kind that gets real values for a reason. */
    private static function reasons(array $draft, array $roles): void
    {
        if (!class_exists(self::YES)) {
            return; // the reasons are in the note of the change
        }
        $reach = new Reach();
        $yes = [];
        foreach ($draft['data'] as $row) {
            if ($row['gets'] !== 'real' || (($row['why'] ?? null) === null && ($row['until'] ?? null) === null)) {
                continue;
            }
            $kind = $reach->column(CallerColumns::place((int)$reach->serviceId($row['service']), $row['table'], $row['column']))?->class;
            if ($kind !== null) {
                $key = $row['role'] . "\0" . strtolower($row['service']) . "\0" . $kind;
                $yes[$key] ??= [
                    'who' => CallerList::roleSwitch($roles[$row['role']]), 'service' => $row['service'], 'kind' => $kind, 'answer' => 'real',
                    'why' => $row['why'] ?? null, 'until' => $row['until'] ?? null, 'apply' => false, 'columns' => [],
                ];
                $yes[$key]['columns'][] = ['table' => $row['table'], 'column' => $row['column']]; // the reason is for these
            }
        }
        foreach ($yes as $one) {
            call_user_func([self::YES, 'add'], $one);
        }
    }
}
