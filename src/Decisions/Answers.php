<?php

namespace DreamFactory\Core\Masking\Decisions;

use DreamFactory\Core\Exceptions\RestException;
use DreamFactory\Core\Masking\Callers\CallerList;
use DreamFactory\Core\Masking\Callers\Gets;
use DreamFactory\Core\Masking\Resources\Handlers\CallersHandler;
use DreamFactory\Core\Masking\Resources\Handlers\ColumnHandler;
use DreamFactory\Core\Masking\Resources\Handlers\ColumnId;
use DreamFactory\Core\Masking\Support\Activity;
use DreamFactory\Core\Masking\Support\CallerColumns;
use DreamFactory\Core\Masking\Support\Catalog;
use DreamFactory\Core\Masking\Support\ColumnFormats;
use DreamFactory\Core\Masking\Support\Subject;
use DreamFactory\Core\Masking\Support\Tables;
use DreamFactory\Core\System\Components\ChangeLog;
use DreamFactory\Core\System\Components\ChangeLogWatches;
use DreamFactory\Core\System\Components\RuleError;
use DreamFactory\Core\System\Components\ServerPlace;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;

/**
 * What somebody sees who opens the link of a question, and what follows from an answer.
 *
 * An answer changes the columns that were asked about, for the caller that was asked about, and nothing else. One that
 * gives the same or less than now acts at once, in the name of the person. One that shows more is kept and waits until
 * an administrator puts it live, who needs the right to make this change by hand.
 */
final class Answers
{
    public const KIND = 'kind:';
    public const NOT_PERSONAL = 'not_personal';

    /** How an answer came that an administrator writes down. */
    public const HOW = ['phone', 'mail', 'in_person'];

    /** Why an answer is not taken although the question is open. The administrator is told. */
    private const PROBLEMS = ['changed', 'gone', 'not_decider'];

    private const WEEK = 'DreamFactory\\Core\\Agents\\Support\\WeekReport';
    private const COUNT = 'DreamFactory\\Core\\Agents\\Support\\DayCount';

    /** Most callers named for one role. */
    private const MOST_CALLERS = 100;

    /**
     * POST data_decision/open {token}: the question, without any value of the database.
     *
     * @return array|false false: there is no such link
     * @throws RestException 410 when it gives nothing any more
     */
    public static function open(#[\SensitiveParameter] string $token): array|false
    {
        $link = Links::find($token);
        if ($link === null) {
            return false;
        }
        $question = Questions::row((int)$link->question_id);
        self::requireAnswerable($question);
        $columns = new Columns();
        $person = self::requireDecider($question, $link);
        self::requireThere($question, Questions::itemsOf($question), $columns);
        Links::opened($link);
        $service = (int)$question->service_id;
        $callers = CallerList::all($columns->reach);
        $calls = self::calls($service, $columns);

        return [
            'for' => $person->name, 'instead_of' => (int)$link->contact_id === (int)$question->contact_id ? null : Deciders::contact((int)$question->contact_id)?->name,
            'asked_by' => $question->asked_by, 'server' => ServerPlace::name(), 'api' => Questions::label($service), 'what_for' => $question->what_for,
            'asked_at' => Clock::iso($question->asked_at), 'answer_by' => Clock::dayOf($question->answer_by),
            'items' => array_map(static fn (array $item): array => self::shown($item, $columns, $callers, $calls), Questions::itemsOf($question)),
            'asked_again' => ServerPlace::day(YesRecords::DAYS),
        ];
    }

    private static function shown(array $item, Columns $columns, array $callers, ?array $calls): array
    {
        $pairs = array_map(Columns::pair(...), $item['places']);
        if ($item['who'] === null) {
            return [
                'item' => $item['item'], 'caller' => null, 'callers' => [], 'kind' => null, 'suggested' => $item['suggested'] ?? null, 'columns' => $pairs, 'today' => 'undecided', 'ask' => null,
                'answers' => self::kinds($columns->reach->column($item['places'][0]), $item['suggested'] ?? null), 'calls_7_days' => null,
            ];
        }
        $who = Subject::fromKey($item['who']);
        $names = [];
        foreach ($callers as $caller) {
            if ($caller['active'] && $caller['subject']->key() === $item['who']) {
                $names[] = $caller['name'];
            }
        }
        $names = array_values(array_unique($names));

        return [
            'item' => $item['item'], 'caller' => YesRecords::caller($item['who'], $columns), 'callers' => array_slice($names, 0, self::MOST_CALLERS), 'more_callers' => max(0, count($names) - self::MOST_CALLERS),
            'kind' => $item['kind'], 'columns' => $pairs, 'today' => $columns->together($who, $item['places']), 'ask' => $item['ask'], 'answers' => self::choices($item, $columns),
            'calls_7_days' => $calls === null || $who->ai ? null : array_sum(array_map(static fn (string $table): int => $calls[$who->roleId][$table] ?? 0, array_unique(array_column($pairs, 'table')))),
        ];
    }

    /** @return list<array{answer:string,example:?string}> with made-up values */
    private static function choices(array $item, Columns $columns): array
    {
        $row = self::madeUp($columns->reach->column($item['places'][0]));
        $general = array_values(array_unique(array_map(static fn (string $place): ?string => ColumnFormats::of($columns->reach->column($place)), $item['places'])));
        $out = [['answer' => Columns::REAL, 'example' => self::sample($row)]];
        foreach ($columns->formats($item['places']) as $format) {
            if ($general !== [$format]) { // that is what covered means here
                $out[] = ['answer' => Columns::FORMAT . $format, 'example' => (new ColumnHandler())->exampleAs($row, $row->class, $format)];
            }
        }
        $out[] = ['answer' => Columns::COVERED, 'example' => $general[0] === null ? null : (new ColumnHandler())->exampleAs($row, $row->class, $general[0])];

        return $out;
    }

    /** What an undecided column can be, the likely kind first. */
    private static function kinds(object $row, ?string $likely): array
    {
        $ids = Catalog::ids();
        if ($likely !== null) {
            $ids = array_values(array_unique([$likely, ...$ids]));
        }
        $handler = new ColumnHandler();
        $out = array_map(static function (string $kind) use ($row, $handler): array {
            $as = self::madeUp($row);
            $as->class = $kind;

            return ['answer' => self::KIND . $kind, 'example' => $handler->exampleAs($as, $kind, ColumnFormats::of($as) ?? 'redact')];
        }, $ids);
        $out[] = ['answer' => self::NOT_PERSONAL, 'example' => null];

        return $out;
    }

    /** Without the examples a scan has kept, which come from the data. */
    private static function madeUp(object $row): object
    {
        $row = clone $row;
        $row->examples = null;

        return $row;
    }

    private static function sample(object $row): ?string
    {
        $key = ColumnFormats::isNumericKey((string)$row->column_name, $row->db_type ?? null, $row->{ColumnFormats::KEY_KIND} ?? null);
        $sample = ColumnFormats::sample($key ? ColumnFormats::NUMBER : '', $row->db_type ?? null) ?? Catalog::sample((string)$row->class);

        return $sample === null ? null : (string)$sample;
    }

    /** @return array<int,array<string,int>>|null answered calls of the last days by role and table; null where nobody counts them */
    private static function calls(int $service, Columns $columns): ?array
    {
        try {
            if (!class_exists(self::WEEK) || !class_exists(self::COUNT) || !call_user_func([self::COUNT, 'available'])) {
                return null;
            }
            $out = [];
            $week = call_user_func([self::WEEK, 'of'], 7, ['caller', 'table'], ['service' => $columns->reach->serviceName($service)], 20000, 0);
            foreach (reset($week) as $one) {
                if (($one['role_id'] ?? null) !== null) {
                    $out[(int)$one['role_id']][(string)$one['table']] = ($out[(int)$one['role_id']][(string)$one['table']] ?? 0) + $one['read'] + $one['create'] + $one['change'] + $one['delete'];
                }
            }

            return $out;
        } catch (\Throwable $e) {
            Log::warning('df-masking: calls could not be counted for a question: ' . get_class($e));

            return null;
        }
    }

    /**
     * POST data_decision/answer {token, answers}
     *
     * @return array|false false: there is no such link
     * @throws RestException
     */
    public static function give(#[\SensitiveParameter] string $token, mixed $answers): array|false
    {
        $link = Links::find($token);
        if ($link === null) {
            return false;
        }
        $id = (int)$link->question_id;
        self::requireAnswerable(Questions::row($id));
        try {
            return Together::run(static function () use ($id, $link, $answers): array {
                $question = Questions::row($id);
                self::requireAnswerable($question);
                $columns = new Columns();
                $person = self::requireDecider($question, $link);
                $items = Questions::itemsOf($question);
                self::requireUnchanged($question, $items, $columns);
                $said = self::checked($items, $answers, $columns);
                $by = Who::clip((string)$person->name);
                $action = "answer-$id-" . bin2hex(random_bytes(4));
                self::close($question, ['answered_by_id' => (int)$person->id, 'answered_by' => $by, 'how' => YesRecords::LINK, 'said_on' => ServerPlace::day(), 'change_id' => $action]);
                $done = [];
                ChangeLog::by(['id' => null, 'name' => $by, 'via' => ChangeLog::ANSWER, 'action' => $action], static function () use ($question, $items, $said, $by, $person, $columns, &$done): void {
                    ChangeLogWatches::masking();
                    $done = self::settle($question, $items, $said, ['name' => $by, 'contact_id' => (int)$person->id, 'how' => YesRecords::LINK, 'said_on' => ServerPlace::day()], $by, false, $columns);
                });

                return $done;
            });
        } catch (RestException $e) {
            self::tell($id, (string)(((array)$e->getContext())['code'] ?? ''), (int)$link->contact_id);
            throw $e;
        }
    }

    /**
     * POST data_decision/question/17/record {answers, said_by, said_on, how}: an answer that came another way. It is
     * kept as told to who writes it down, and acts at once, with the rights of that person.
     *
     * @throws RestException
     */
    public static function record(int $id, array $given): array
    {
        Who::requirePerson();
        $how = $given['how'] ?? null;
        if (!in_array($how, self::HOW, true)) {
            throw RuleError::of(400, 'how', "'how' is one of: " . implode(', ', self::HOW) . '.');
        }

        return Together::run(static function () use ($id, $given, $how): array {
            $question = Questions::row($id);
            Questions::requireOpen($question);
            $on = $given['said_on'] ?? ServerPlace::day();
            if (!ServerPlace::isDay($on) || $on > ServerPlace::day() || $on < Clock::dayOf($question->asked_at)) {
                throw RuleError::of(400, 'said_on', "'said_on' is a day since the question was asked.");
            }
            $by = $given['said_by'] ?? (int)$question->contact_id;
            if (!is_int($by)) {
                throw RuleError::of(400, 'said_by', "'said_by' is the id of a contact.");
            }
            $columns = new Columns();
            $person = self::requireDecider($question, (object)['contact_id' => $by]);
            $items = Questions::itemsOf($question);
            self::requireUnchanged($question, $items, $columns);
            $said = self::checked($items, $given['answers'] ?? null, $columns);
            $name = Who::clip($person->name . ', told to ' . Who::name());
            self::close($question, ['answered_by_id' => (int)$person->id, 'answered_by' => $name, 'how' => $how, 'said_on' => $on, 'recorded_by_id' => Who::id()]);

            return self::settle($question, $items, $said, ['name' => $name, 'contact_id' => (int)$person->id, 'user_id' => Who::id(), 'how' => $how, 'said_on' => $on], $name, true, $columns);
        });
    }

    /**
     * POST data_decision/question/17/apply: puts live what an answer gives more than there is.
     *
     * @throws RestException
     */
    public static function apply(int $id): array
    {
        Who::requirePerson();

        return Together::run(static function () use ($id): array {
            $question = Questions::row($id);
            $answers = array_column((array)json_decode((string)$question->answers, true), null, 'item');
            if ($question->state !== Questions::ANSWERED || !$question->waits) {
                throw RuleError::of(409, 'nothing_waits', 'No answer of this question waits to be put live.');
            }
            $waiting = array_filter($answers, static fn (array $one): bool => !$one['applied'] && !Questions::lapsed($one));
            if ($waiting === []) {
                throw RuleError::of(409, 'lapsed', 'This answer was for a time that is over. Ask again.');
            }
            $columns = new Columns();
            $items = array_values(array_filter(Questions::itemsOf($question), static fn (array $item): bool => isset($waiting[$item['item']])));
            self::requireDecider($question, (object)['contact_id' => (int)$question->answered_by_id]);
            self::requireUnchanged($question, $items, $columns);
            if (DB::table(Tables::QUESTION)->where('id', $id)->where('state', Questions::ANSWERED)->where('waits', true)->update(['waits' => false, 'applied_at' => Clock::now(), 'applied_by' => Who::name()]) === 0) {
                throw RuleError::of(409, 'nothing_waits', 'No answer of this question waits to be put live.');
            }

            return self::settle($question, $items, $waiting, ['name' => (string)$question->answered_by, 'contact_id' => (int)$question->answered_by_id, 'how' => (string)$question->how, 'said_on' => $question->said_on],
                Who::clip($question->answered_by . ', put live by ' . Who::name()), true, $columns, array_diff_key($answers, $waiting));
        });
    }

    /**
     * Makes of answers what follows from them, keeps them with the question and as a yes, and says what was done.
     *
     * @param array<int,array{item:int,answer:string,why:?string,until:?string,applied:bool}> $said by item
     * @param array  $by      name, contact_id, how, said_on and perhaps user_id of who said it
     * @param string $byName  in whose name the settings change
     * @param bool   $pressed an administrator does this: what shows more is made as well, when they may do that by hand
     * @param array  $before  answers of the question that were dealt with earlier
     */
    private static function settle(object $question, array $items, array $said, array $by, string $byName, bool $pressed, Columns $columns, array $before = []): array
    {
        $items = array_values(array_filter($items, static fn (array $item): bool => isset($said[$item['item']])));
        $more = [];
        $needsSuper = false;
        foreach ($items as $item) {
            [$shows, $super] = self::showsMore([$item], $said, $columns);
            $more[$item['item']] = $shows;
            $needsSuper = $needsSuper || $super;
        }
        $now = array_values(array_filter($items, static fn (array $item): bool => $pressed || !$more[$item['item']]));
        $together = self::showsMore($now, $said, $columns);
        if ($pressed && ($needsSuper || $together[1])) {
            Who::requireSuperAdmin('This answer gives real values, which only the super admin can do.');
        }
        if (!$pressed && $together[0]) {
            $now = []; // no one of them alone, but all of them together
        }
        // an administrator who puts it live or writes it down is known by the account as well
        Activity::by($byName, static fn () => self::make($now, $said, $byName, $columns), $pressed ? Who::id() : null);
        $is = new Columns();
        $told = [];
        $made = array_column($now, 'item');
        foreach ($items as &$item) {
            $answer = &$said[$item['item']];
            $answer['applied'] = in_array($item['item'], $made, true);
            $who = $item['who'] === null ? null : Subject::fromKey($item['who']);
            $told[] = ['item' => $item['item'], 'from' => $who === null ? 'undecided' : $columns->together($who, $item['places']),
                'to' => $answer['applied'] && $who !== null ? $is->together($who, $item['places']) : $answer['answer'], 'applied' => $answer['applied']];
            if ($answer['applied'] && $who !== null) {
                YesRecords::store([
                    'who' => $item['who'], 'service_id' => (int)$question->service_id, 'class' => $item['kind'], 'answer' => $answer['answer'], 'why' => $answer['why'], 'until' => $answer['until'],
                    'places' => $item['places'], 'by_name' => $by['name'], 'contact_id' => $by['contact_id'], 'user_id' => $by['user_id'] ?? null, 'how' => $by['how'], 'said_on' => $by['said_on'],
                    'question_id' => (int)$question->id,
                ], $columns);
            }
            unset($answer);
        }
        unset($item);
        $waits = array_filter($said, static fn (array $one): bool => !$one['applied']) !== [];
        $all = $said + $before;
        ksort($all);
        DB::table(Tables::QUESTION)->where('id', $question->id)->update(['answers' => json_encode(array_values($all), JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES), 'waits' => $waits]
            + ($waits ? ['items' => self::standing($question, $said, $is)] : []));
        ChangeLog::record('decision', 'question:' . $question->id, YesRecords::name((int)$question->service_id, null, $columns), ChangeLog::CHANGED, [
            ...array_map(static fn (array $one): array => ['field' => 'answer', 'id' => $one['item'], 'old' => null, 'new' => $one['to'] . ($one['applied'] ? '' : ', waits for an administrator')], $told),
            ...YesRecords::lines(['answered_by' => $by['name'], 'asked_by' => $question->asked_by]),
        ]);
        $days = array_filter(array_column($said, 'until'));

        return ['applied' => !$waits] + ($waits ? ['waits_for' => Questions::ADMINISTRATOR] : []) + ['items' => $told, 'asked_again' => $days === [] ? null : min($days)];
    }

    /** The items, those that wait with how their columns stand now: the rest of the answer may have changed that. */
    private static function standing(object $question, array $said, Columns $is): string
    {
        return Questions::json(array_map(static fn (array $item): array => isset($said[$item['item']]) && !$said[$item['item']]['applied']
            ? ['was' => Questions::item($item['who'], $item['kind'], $item['places'], $item['ask'], $is)['was']] + $item : $item, Questions::itemsOf($question)));
    }

    /** Changes the settings, in the name of somebody. */
    private static function make(array $items, array $said, string $byName, Columns $columns): void
    {
        $columnsOf = [];
        foreach ($items as $item) {
            if ($item['who'] === null) {
                ['answer' => $answer, 'why' => $why] = $said[$item['item']];
                $class = $answer === self::NOT_PERSONAL ? null : substr($answer, strlen(self::KIND));
                $pair = Columns::pair($item['places'][0]);
                [$service] = CallerColumns::parts($item['places'][0]);
                $columnsOf[json_encode([$class, $class === null ? $why : null])][] = ColumnId::format((string)$columns->reach->serviceName($service), $pair['table'], $pair['column']);
            }
        }
        foreach ($columnsOf as $what => $ids) {
            [$class, $why] = json_decode((string)$what, true);
            (new ColumnHandler())->apply($ids, $class, $why, $byName);
        }
        $body = self::body($items, $said, $columns);
        if ($body !== null) {
            (new CallersHandler())->apply($body, $byName);
        }
    }

    private static function body(array $items, array $said, Columns $columns): ?array
    {
        $of = array_values(array_filter($items, static fn (array $item): bool => $item['who'] !== null));

        return $of === [] ? null : $columns->body(array_map(static fn (array $item): array => ['who' => $item['who'], 'places' => $item['places'], 'answer' => $said[$item['item']]['answer']], $of));
    }

    /** @return array{0:bool,1:bool} whether somebody would see more than now, and whether by hand only the super admin could do it */
    private static function showsMore(array $items, array $said, Columns $columns): array
    {
        $more = false;
        foreach ($items as $item) {
            $more = $more || ($item['who'] === null && self::decidingShowsMore($item['places'][0], $said[$item['item']]['answer'], $columns));
        }
        $body = self::body($items, $said, $columns);
        if ($body === null) {
            return [$more, false];
        }
        $plan = CallersHandler::rehearsed($body);
        $places = array_merge(...array_column($items, 'places'));
        $was = new Gets($plan['before'], $plan['reach']);
        $is = new Gets($plan['after'], $plan['reach']);
        foreach ($items as $item) {
            $who = $item['who'] === null ? null : Subject::fromKey($item['who']);
            foreach ($who === null ? [] : ($who->ai ? [$who] : [$who, Subject::role($who->roleId, true)]) as $one) {
                foreach (array_unique([...$places, ...$was->places($one), ...$is->places($one)]) as $place) {
                    $more = $more || Columns::showsMore($was, $is, $one, $place);
                }
            }
        }

        return [$more || $plan['gives'], $plan['gives']];
    }

    /** A decision about a column is one for everybody. */
    private static function decidingShowsMore(string $place, string $answer, Columns $columns): bool
    {
        $class = $answer === self::NOT_PERSONAL ? null : substr($answer, strlen(self::KIND));
        $everybody = [Subject::role(null), Subject::role(null, true), Subject::admin(null), Subject::admin(null, true)];
        foreach (DB::table('role')->pluck('id') as $id) {
            array_push($everybody, Subject::role((int)$id), Subject::role((int)$id, true));
        }
        $is = $class === null ? null : new Gets($columns->gets->rules, $columns->reach->deciding([$place => ['verdict' => 'masked', 'class' => $class, 'source' => 'admin']]));
        foreach ($everybody as $who) {
            if ($is === null ? !$columns->gets->column($who, $place) : Columns::showsMore($columns->gets, $is, $who, $place)) {
                return true;
            }
        }

        return false;
    }

    /**
     * @return array<int,array{item:int,answer:string,why:?string,until:?string,applied:bool}> by item
     * @throws RestException
     */
    private static function checked(array $items, mixed $answers, Columns $columns): array
    {
        if (!is_array($answers) || !array_is_list($answers) || $answers === []) {
            throw RuleError::of(400, 'answers', "'answers' is a list of {item, answer, why, until}.");
        }
        $byItem = array_column($items, null, 'item');
        $out = [];
        foreach ($answers as $one) {
            $number = is_array($one) ? $one['item'] ?? null : null;
            if (!is_int($number) || !isset($byItem[$number]) || isset($out[$number])) {
                throw RuleError::of(400, 'answers', "Each answer has the 'item' of the question it is for, and each item one answer.");
            }
            try {
                $out[$number] = self::one($byItem[$number], $one, $columns);
            } catch (RestException $e) {
                throw RuleError::of(400, (string)(((array)$e->getContext())['code'] ?? 'answers'), $e->getMessage(), ['item' => $number]);
            }
        }
        // somebody may not know what a column is; it stays undecided then
        $missing = array_values(array_filter(array_keys($byItem), static fn (int $number): bool => $byItem[$number]['who'] !== null && !isset($out[$number])));
        if ($missing !== []) {
            throw RuleError::of(400, 'answers', 'Every item needs an answer.', ['items' => $missing]);
        }

        return $out;
    }

    private static function one(array $item, array $given, Columns $columns): array
    {
        $answer = $given['answer'] ?? null;
        $why = YesRecords::why($given['why'] ?? null);
        if ($item['who'] === null) {
            if ($answer !== self::NOT_PERSONAL && (!is_string($answer) || !str_starts_with($answer, self::KIND) || !Catalog::has(substr($answer, strlen(self::KIND))))) {
                throw RuleError::of(400, 'answer', 'The answer is kind:<kind> or not_personal.');
            }

            return ['item' => $item['item'], 'answer' => $answer, 'why' => $why, 'until' => YesRecords::until($given['until'] ?? null), 'applied' => false];
        }
        $answer = YesRecords::answer($answer, $item['places'], $columns);
        if ($answer === Columns::REAL && $why === null) {
            throw RuleError::of(400, 'why', "Say why in 'why'.");
        }
        $until = array_key_exists('until', $given) ? YesRecords::until($given['until']) : ($answer === Columns::REAL ? ServerPlace::day(YesRecords::DAYS) : null);

        return ['item' => $item['item'], 'answer' => $answer, 'why' => $why, 'until' => $until, 'applied' => false];
    }

    /** One of two answers at the same time comes first. @throws RestException */
    private static function close(object $question, array $more): void
    {
        if (DB::table(Tables::QUESTION)->where('id', $question->id)->where('state', Questions::OPEN)
            ->update($more + ['state' => Questions::ANSWERED, 'answered_at' => Clock::now(), 'problem' => null]) === 0) {
            self::requireAnswerable(Questions::row((int)$question->id));
            throw RuleError::of(409, 'busy', 'Somebody else answered at the same moment.');
        }
    }

    /** @throws RestException 410 */
    private static function requireAnswerable(object $question): void
    {
        $state = Questions::state($question);
        if ($state === Questions::ANSWERED) {
            throw RuleError::of(410, 'answered', 'This question has been answered.', ['at' => Clock::iso($question->answered_at), 'by' => $question->answered_by]);
        }
        if ($state === Questions::NO_ANSWER) {
            throw RuleError::of(410, 'expired', 'The time to answer is over. Nothing was changed.', ['at' => Clock::iso($question->answer_by)]);
        }
        if ($state !== Questions::OPEN) {
            throw RuleError::of(410, 'withdrawn', 'This question was taken back.');
        }
    }

    /** Who a link or an answer is of, when they still decide. @throws RestException 409 */
    private static function requireDecider(object $question, object $link): object
    {
        $asked = Deciders::person((int)$question->service_id, (int)$question->contact_id);
        $person = $asked !== null && Deciders::mayAnswerFor($asked, (int)$link->contact_id) ? Deciders::contact((int)$link->contact_id) : null;

        return $person ?? throw RuleError::of(409, 'not_decider', 'This person does not decide about this any more. Nothing was changed.');
    }

    /** @throws RestException 409 */
    private static function requireThere(object $question, array $items, Columns $columns): void
    {
        $there = $columns->reach->serviceName((int)$question->service_id) !== null;
        foreach ($items as $item) {
            $who = $item['who'] === null ? null : Subject::fromKey($item['who']);
            $there = $there && ($who === null || $columns->reach->roleName((int)$who->roleId) !== null)
                && array_filter($item['places'], static fn (string $place): bool => $columns->reach->column($place) === null) === [];
        }
        if (!$there) {
            throw RuleError::of(409, 'gone', 'What was asked about is not there any more. Nothing was changed.');
        }
    }

    /** @throws RestException 409 with how it is now */
    private static function requireUnchanged(object $question, array $items, Columns $columns): void
    {
        self::requireThere($question, $items, $columns);
        $now = [];
        foreach ($items as $item) {
            $who = $item['who'] === null ? null : Subject::fromKey($item['who']);
            foreach ($item['places'] as $i => $place) {
                if ($columns->stand($who, $place) !== ($item['was'][$i] ?? null)) {
                    $now[] = ['item' => $item['item']] + Columns::pair($place) + ['now' => $who === null ? $columns->reach->column($place)->class ?? null : $columns->now($who, $place)];
                }
            }
        }
        if ($now !== []) {
            throw RuleError::of(409, 'changed', 'This was changed since the question was asked. Nothing was changed now.', ['now' => $now]);
        }
    }

    /** Notes with the question that an answer could not be taken, and tells who asked, once. */
    private static function tell(int $id, string $code, int $contact): void
    {
        if (!in_array($code, self::PROBLEMS, true)
            || DB::table(Tables::QUESTION)->where('id', $id)->where(static fn ($q) => $q->whereNull('problem')->orWhere('problem', '<>', $code))->update(['problem' => $code]) === 0) {
            return;
        }
        $question = Questions::row($id);
        $admin = $question->asked_by_id === null ? null : DB::table('user')->where('id', $question->asked_by_id)->where('is_active', true)->first(['name', 'email']);
        if ($admin !== null) {
            Mail::send($admin->email, 'problem', ['name' => $admin->name, 'person' => Deciders::contact($contact)?->name ?? 'Somebody', 'reason' => Mail::text("problem_$code")] + Questions::words($question));
        }
    }

    private function __construct()
    {
    }
}
