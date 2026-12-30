<?php

namespace DreamFactory\Core\Masking\Decisions;

use DreamFactory\Core\Masking\Support\Subject;
use DreamFactory\Core\Masking\Support\Tables;
use DreamFactory\Core\System\Components\Post;
use DreamFactory\Core\System\Components\RuleError;
use DreamFactory\Core\System\Components\ServerPlace;
use Illuminate\Support\Facades\DB;

/**
 * What has to happen about decisions at some time (masking:decisions): questions are brought to mind half-way to their
 * day, and a day before it also to who stands in; an answer with a day is asked for again two weeks before it.
 *
 * Without e-mail nothing is sent and nothing is noted as sent. What ends on a day ends without this as well; here it is
 * only written down.
 */
final class Reminders
{
    private const DAY = 86400;

    /** Questions and records looked at in one run. */
    private const AT_ONCE = 200;

    public static function available(): bool
    {
        return Tables::haveDecisions();
    }

    /** @return int how many things were done */
    public static function run(): int
    {
        $done = DB::table(Tables::QUESTION)->where('state', Questions::OPEN)->where('answer_by', '<', Clock::now())->update(['state' => Questions::NO_ANSWER]);
        $done += self::lapse();
        if (Mail::state() === Post::READY) {
            $done += self::remind() + self::askAgain();
        }

        return $done;
    }

    /** Answers nobody put live by their day do not wait any more. */
    private static function lapse(): int
    {
        $done = 0;
        foreach (DB::table(Tables::QUESTION)->where('state', Questions::ANSWERED)->where('waits', true)->orderBy('id')->get(['id', 'waits', 'answers']) as $row) {
            if (!Questions::waits($row, (array)json_decode((string)$row->answers, true))) {
                $done += DB::table(Tables::QUESTION)->where('id', $row->id)->where('waits', true)->update(['waits' => false]);
            }
        }

        return $done;
    }

    private static function remind(): int
    {
        $done = 0;
        $now = now()->getTimestamp();
        foreach (DB::table(Tables::QUESTION)->where('state', Questions::OPEN)->where(static fn ($q) => $q->whereNull('reminded_at')->orWhereNull('deputy_told_at'))
            ->orderBy('answer_by')->orderBy('id')->limit(self::AT_ONCE)->get() as $row) {
            [$from, $to] = [Clock::seconds($row->asked_at), Clock::seconds($row->answer_by)];
            $person = Deciders::person((int)$row->service_id, (int)$row->contact_id);
            if ($person === null) {
                continue;
            }
            $deputy = Deciders::contact($person->deputy_id === null ? null : (int)$person->deputy_id);
            foreach ([
                ['reminded_at', $from + intdiv($to - $from, 2), $person, 'remind'],
                ['deputy_told_at', $to - self::DAY, $deputy, 'deputy'],
            ] as [$field, $at, $contact, $text]) {
                if ($row->$field !== null || $now < $at || $contact === null || !Post::isAddress($contact->email)) {
                    continue;
                }
                // of two servers one sends it
                if (DB::table(Tables::QUESTION)->where('id', $row->id)->where('state', Questions::OPEN)->whereNull($field)->update([$field => Clock::now()]) === 0) {
                    continue;
                }
                if (!Questions::mail($row, Links::make((int)$row->id, (int)$contact->id, (string)Clock::read($row->answer_by)), $text, ['person' => $person->name])) {
                    DB::table(Tables::QUESTION)->where('id', $row->id)->update([$field => null]);

                    return $done; // the mail server does not take anything now; the next run tries again
                }
                $done++;
            }
        }

        return $done;
    }

    /** Asks whoever decides now whether an answer is still right. It stays as it is until somebody answers. */
    private static function askAgain(): int
    {
        $done = 0;
        foreach (YesRecords::open()->whereNull('asked_again_at')->whereNotNull('until')->where('until', '<=', ServerPlace::day(YesRecords::DUE_DAYS))
            ->orderBy('until')->orderBy('id')->limit(self::AT_ONCE)->get() as $yes) {
            $person = self::whom($yes);
            if ($person === null) {
                continue; // it is on the list of the administrators
            }
            try {
                $made = Together::run(static function () use ($yes, $person): array {
                    $columns = new Columns();
                    $item = self::item($yes, $columns);
                    if ($item === null || YesRecords::open()->where('id', $yes->id)->whereNull('asked_again_at')->update(['asked_again_at' => Clock::now()]) === 0) {
                        return [];
                    }
                    Questions::requireNew((int)$yes->service_id, [$item]);

                    return Questions::store((int)$yes->service_id, $person, [['item' => 1] + $item], Clock::endOf(max((string)$yes->until, ServerPlace::day(2))),
                        ['asked_by' => ServerPlace::name() ?? 'DreamFactory', 'yes_id' => (int)$yes->id], $columns);
                });
            } catch (\DreamFactory\Core\Exceptions\RestException $e) {
                continue; // it is being asked already, or something else is changing: another time
            }
            if ($made !== []) {
                $done++;
                Questions::mail(Questions::row($made['id']), $made['link'], 'again', ['said' => Mail::day($yes->said_on), 'who' => $yes->by_name, 'until' => Mail::day($yes->until)]);
            }
        }

        return $done;
    }

    /** Who said it, when they still decide, else the first who does and can be written to. */
    private static function whom(object $yes): ?object
    {
        $ids = DB::table(Tables::DECIDER)->where('service_id', $yes->service_id)->orderBy('id')->pluck('contact_id')->map(static fn ($id): int => (int)$id)->all();
        usort($ids, static fn (int $a, int $b): int => ($b === (int)$yes->contact_id) <=> ($a === (int)$yes->contact_id));
        foreach ($ids as $id) {
            $person = Deciders::contact($id);
            if ($person !== null && Post::isAddress($person->email)) {
                return $person;
            }
        }

        return null;
    }

    /** The question whether it is still right; null when it is not so any more, or not about a role. */
    private static function item(object $yes, Columns $columns): ?array
    {
        $who = Subject::fromKey((string)$yes->who);
        if ($who?->roleId === null || $columns->reach->roleName($who->roleId) === null) {
            return null;
        }
        $places = array_values(array_intersect(YesRecords::places($yes), $columns->ofKind((int)$yes->service_id, (string)$yes->class, $who)));
        foreach ($places as $place) {
            if (!$columns->isSo($who, $place, (string)$yes->answer)) {
                return null;
            }
        }

        return $places === [] ? null : Questions::item((string)$yes->who, (string)$yes->class, $places, (string)$yes->answer, $columns);
    }

    private function __construct()
    {
    }
}
