<?php

namespace DreamFactory\Core\Masking\Decisions;

use DreamFactory\Core\Masking\Support\Tables;
use Illuminate\Support\Facades\DB;

/** An API or a role was deleted: nobody decides about it any more, open questions end. What was said is kept. */
final class Gone
{
    public static function service(int $id): void
    {
        if (Tables::haveDecisions()) {
            DB::table(Tables::DECIDER)->where('service_id', $id)->delete();
            DB::table(Tables::QUESTION)->where('service_id', $id)->where(static fn ($q) => $q->where('state', Questions::OPEN)->orWhere('waits', true))
                ->update(['state' => Questions::WITHDRAWN, 'waits' => false]);
            YesRecords::open()->where('service_id', $id)->update(['ended_at' => Clock::now()]);
        }
    }

    /** Questions about a role may be about others as well; an answer says that the role is gone. */
    public static function role(int $id): void
    {
        if (Tables::haveDecisions()) {
            YesRecords::open()->whereIn('who', ["role:$id", "role:$id:ai"])->update(['ended_at' => Clock::now()]);
        }
    }

    private function __construct()
    {
    }
}
