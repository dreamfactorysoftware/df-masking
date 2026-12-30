<?php

namespace DreamFactory\Core\Masking\Decisions;

use DreamFactory\Core\Exceptions\RestException;
use DreamFactory\Core\Masking\Resources\Handlers\CallersHandler;
use DreamFactory\Core\Masking\Support\CallerColumns;
use DreamFactory\Core\Masking\Support\Caller;
use DreamFactory\Core\Masking\Support\Catalog;
use DreamFactory\Core\Masking\Support\Subject;
use DreamFactory\Core\Masking\Support\Tables;
use DreamFactory\Core\System\Components\AllOrNothing;
use DreamFactory\Core\System\Components\ChangeLog;
use DreamFactory\Core\System\Components\RuleError;
use DreamFactory\Core\System\Components\ServerPlace;
use Illuminate\Support\Facades\DB;

/**
 * Who said that a caller gets a kind of personal data the way it does, why, and until when nobody asks again (dm_yes).
 *
 * One for each caller, API and kind; a new one ends the old, which is kept. A record is about the columns there were:
 * one found later is not in it. It changes nothing by itself, and nothing ends on its day.
 */
final class YesRecords
{
    public const WHY = 200;

    /** Until when, in days: at most, and when nobody says. */
    public const MOST_DAYS = 730;
    public const DAYS = 365;

    /** How it was said: by an administrator here, with a link, or told to an administrator. */
    public const HERE = 'here';
    public const LINK = 'link';

    /** Nobody is asked again earlier than this many days before the day. */
    public const DUE_DAYS = 14;

    /**
     * POST data_decision/yes {who, service, kind, answer, why?, until?, columns?, apply?}
     *
     * @throws RestException
     */
    public static function make(array $given): array
    {
        Who::requirePerson();
        $apply = $given['apply'] ?? false;
        if (!is_bool($apply)) {
            throw RuleError::of(400, 'apply', "'apply' is true or false.");
        }
        $given += ['until' => ServerPlace::day(self::DAYS)];
        if (($given['answer'] ?? null) === Columns::REAL && self::why($given['why'] ?? null) === null) {
            throw RuleError::of(400, 'why', "Say why in 'why'.");
        }

        self::checked($given, new Columns());

        $do = static function () use ($given, $apply): array {
            if ($apply) {
                self::set($given);
            }
            $id = self::add($given);
            if ($id === 0) {
                throw RuleError::of(409, 'not_so', 'It is not so at the moment: no column of this kind comes that way. Send apply: true to set it.');
            }

            return self::told(DB::table(Tables::YES)->where('id', $id)->first());
        };

        return $apply ? Together::run($do) : AllOrNothing::run($do);
    }

    /** Makes it so, with the checks and the lock of PATCH data_masking/callers. */
    private static function set(array $given): void
    {
        $columns = new Columns();
        $one = self::checked($given, $columns);
        if ($one['places'] === []) {
            throw RuleError::of(409, 'no_right', 'The caller can read no column of this kind.');
        }
        $body = $columns->body([$one]);
        if (CallersHandler::rehearsed($body)['gives'] && !Caller::current()->isSuperAdmin()) {
            Who::requireSuperAdmin('Only the super admin can give real values.');
        }
        (new CallersHandler())->patch($body);
    }

    /**
     * Records why something is so, for the columns it is so for; within a transaction where there is one.
     *
     * @param array $yes who, service, kind, answer, why, until and perhaps columns
     * @return int id, 0 when it is so for no column
     * @throws RestException
     */
    public static function add(array $yes): int
    {
        $columns = new Columns();
        $one = self::checked($yes, $columns, false);
        $who = Subject::fromKey($one['who']);
        $places = array_values(array_filter($one['places'], static fn (string $place): bool => $columns->isSo($who, $place, $one['answer'])));

        return $places === [] ? 0 : self::store(['places' => $places] + $one + [
            'by_name' => Who::name(), 'user_id' => Who::id(), 'how' => self::HERE, 'said_on' => ServerPlace::day(),
        ], $columns);
    }

    /** @return array{who:string,service_id:int,class:string,answer:string,why:?string,until:?string,places:list<string>} */
    private static function checked(array $given, Columns $columns, bool $strict = true): array
    {
        $who = self::who($given['who'] ?? null, $columns);
        [$service] = $columns->service($given['service'] ?? null);
        $kind = $given['kind'] ?? null;
        if (!is_string($kind) || !Catalog::has($kind)) {
            throw RuleError::of(400, 'kind', "'kind' is one of: " . implode(', ', Catalog::ids()) . '.');
        }
        $places = $columns->ofKind($service, $kind, $who);
        if (isset($given['columns'])) {
            $named = $columns->named($service, $given['columns']);
            if ($strict && array_diff($named, $places) !== []) {
                throw RuleError::of(400, 'columns', "'columns' are columns of this kind that the caller can read.");
            }
            $places = array_values(array_intersect($named, $places));
        }

        return [
            'who' => (string)$who->key(), 'service_id' => $service, 'class' => $kind, 'answer' => self::answer($given['answer'] ?? null, $places, $columns),
            'why' => self::why($given['why'] ?? null), 'until' => self::until($given['until'] ?? null), 'places' => $places,
        ];
    }

    /** A role or the administrators, as themselves or as an AI session. @throws RestException */
    public static function who(mixed $who, Columns $columns): Subject
    {
        $subject = is_string($who) ? Subject::fromKey($who) : null;
        if ($subject === null || $subject->isNobody()) {
            throw RuleError::of(400, 'who', "'who' is role:<id>, role:<id>:ai, admins or admins:ai.");
        }
        if ($subject->roleId !== null && $columns->reach->roleName($subject->roleId) === null) {
            throw RuleError::of(404, 'role', "There is no role for '$who'.");
        }

        return $subject;
    }

    /** @param list<string> $places @throws RestException */
    public static function answer(mixed $answer, array $places, Columns $columns): string
    {
        $formats = array_map(static fn (string $format): string => Columns::FORMAT . $format, $columns->formats($places));
        if (!is_string($answer) || !in_array($answer, [Columns::REAL, Columns::COVERED, ...$formats], true)) {
            throw RuleError::of(400, 'answer', 'The answer is one of: ' . implode(', ', [Columns::REAL, Columns::COVERED, ...$formats]) . '.');
        }

        return $answer;
    }

    /** @throws RestException */
    public static function why(mixed $why): ?string
    {
        if ($why !== null && !is_string($why)) {
            throw RuleError::of(400, 'why', "'why' is a text.");
        }
        $why = trim((string)preg_replace('/[\s\p{C}]+/u', ' ', mb_scrub((string)$why)));
        if (mb_strlen($why) > self::WHY) {
            throw RuleError::of(400, 'why', "'why' has at most " . self::WHY . ' characters.');
        }

        return $why === '' ? null : $why;
    }

    /** @throws RestException */
    public static function until(mixed $until): ?string
    {
        return $until === null ? null : Clock::dayIn($until, 'until', 1, self::MOST_DAYS);
    }

    /**
     * @param array $yes who, service_id, class, answer, why, until, places, by_name, how, said_on; contact_id, user_id, question_id
     */
    public static function store(array $yes, Columns $columns): int
    {
        $now = Clock::now();
        $by = Who::clip($yes['by_name']);
        self::open()->where('who', $yes['who'])->where('service_id', $yes['service_id'])->where('class', $yes['class'])->update(['ended_at' => $now, 'ended_by' => $by]);
        $id = (int)DB::table(Tables::YES)->insertGetId([
            'places' => json_encode(array_map(static fn (string $place): array => array_values(Columns::pair($place)), $yes['places']), JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES),
            'by_name' => $by, 'made_at' => $now,
        ] + $yes + ['contact_id' => null, 'user_id' => null, 'question_id' => null]);
        ChangeLog::record('decision', "yes:$id", self::name($yes['service_id'], $yes['class'], $columns), ChangeLog::CREATED, self::lines([
            'for' => self::caller($yes['who'], $columns), 'answer' => $yes['answer'], 'why' => $yes['why'], 'until' => $yes['until'], 'columns' => count($yes['places']),
            'said_by' => $by,
        ]));

        return $id;
    }

    /** DELETE data_decision/yes/31: the record ends, the setting stays. @throws RestException */
    public static function end(int $id): array
    {
        Who::requirePerson();

        return DB::transaction(static function () use ($id): array {
            $row = DB::table(Tables::YES)->where('id', $id)->first();
            if ($row === null) {
                throw RuleError::of(404, 'yes', "There is no yes $id.");
            }
            if (self::open()->where('id', $id)->update(['ended_at' => Clock::now(), 'ended_by' => Who::name()]) > 0) {
                ChangeLog::record('decision', "yes:$id", self::name((int)$row->service_id, (string)$row->class, new Columns()), ChangeLog::DELETED,
                    self::lines(['answer' => $row->answer, 'why' => $row->why, 'until' => $row->until, 'said_by' => $row->by_name], true));
            }

            return ['id' => $id];
        });
    }

    /** Those that have not ended. */
    public static function open(): \Illuminate\Database\Query\Builder
    {
        return DB::table(Tables::YES)->whereNull('ended_at');
    }

    /** Whether it is time to ask again. */
    public static function isDue(?string $until): bool
    {
        return $until !== null && $until <= ServerPlace::day(self::DUE_DAYS);
    }

    /** @return list<string> places of a stored record */
    public static function places(object $row): array
    {
        return array_map(static fn (array $one): string => CallerColumns::place((int)$row->service_id, (string)$one[0], (string)$one[1]), (array)json_decode((string)$row->places, true));
    }

    private static function told(object $row): array
    {
        return ['id' => (int)$row->id, 'by' => (string)$row->by_name, 'said_on' => $row->said_on, 'columns' => count(self::places($row)), 'until' => $row->until];
    }

    /** "claims, email" */
    public static function name(int $service, ?string $kind, Columns $columns): string
    {
        return implode(', ', array_filter([$columns->reach->serviceName($service) ?? "API $service", $kind]));
    }

    /** The name of a role, or whom else a setting belongs to. */
    public static function caller(string $who, Columns $columns): string
    {
        $subject = Subject::fromKey($who);
        $name = $subject?->roleId === null ? ($subject?->admin ? 'Administrators' : $who) : $columns->reach->roleName($subject->roleId) ?? $who;

        return $subject?->ai ? "AI with the role $name" : $name;
    }

    /** @return list<array> lines for the change log */
    public static function lines(array $values, bool $gone = false): array
    {
        $out = [];
        foreach ($values as $field => $value) {
            if ($value !== null) {
                $out[] = ['field' => $field, 'old' => $gone ? $value : null, 'new' => $gone ? null : $value];
            }
        }

        return $out;
    }

    private function __construct()
    {
    }
}
