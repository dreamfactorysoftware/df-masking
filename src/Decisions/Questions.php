<?php

namespace DreamFactory\Core\Masking\Decisions;

use DreamFactory\Core\Exceptions\RestException;
use DreamFactory\Core\Masking\Callers\Gets;
use DreamFactory\Core\Masking\Callers\Reach;
use DreamFactory\Core\Masking\Sheet\Kinds;
use DreamFactory\Core\Masking\Sheet\Said;
use DreamFactory\Core\Masking\Support\AccessRules;
use DreamFactory\Core\Masking\Support\Catalog;
use DreamFactory\Core\Masking\Support\ColumnGroups;
use DreamFactory\Core\Masking\Support\Subject;
use DreamFactory\Core\Masking\Support\Tables;
use DreamFactory\Core\System\Components\ChangeLog;
use DreamFactory\Core\System\Components\Contacts;
use DreamFactory\Core\System\Components\RuleError;
use DreamFactory\Core\System\Components\ServerPlace;
use Illuminate\Support\Facades\DB;

/**
 * Questions to the people who decide about an API (dm_question).
 *
 * An item asks about the columns of one kind for one caller, or what one column is that nobody has decided about. It
 * remembers how these columns stood when it was asked: an answer to something that was changed since is not taken.
 *
 * No answer by the day is a no: nothing changes. That holds by the time itself, whether or not a scheduler runs.
 */
final class Questions
{
    public const OPEN = 'open';
    public const ANSWERED = 'answered';
    public const NO_ANSWER = 'no_answer';
    public const WITHDRAWN = 'withdrawn';
    public const STATES = [self::OPEN, self::ANSWERED, self::NO_ANSWER, self::WITHDRAWN];

    public const ADMINISTRATOR = 'administrator';

    /** Days to answer in: when nobody says, and at most. */
    private const DAYS = 7;
    private const MOST_DAYS = 31;

    private const MOST_COLUMNS = 50;
    private const MOST_ITEMS = 50;
    private const MOST_PLACES = 500;

    private const LIMIT = 200;
    private const MOST = 1000;

    /**
     * POST data_decision/question {service, contact_id, items, what_for?, answer_by?, send?}
     *
     * @throws RestException
     */
    public static function ask(array $given): array
    {
        Who::requirePerson();
        $until = isset($given['answer_by']) ? Clock::dayIn($given['answer_by'], 'answer_by', 1, self::MOST_DAYS) : ServerPlace::day(self::DAYS);
        $send = $given['send'] ?? false;
        if (!is_bool($send)) {
            throw RuleError::of(400, 'send', "'send' is true or false.");
        }
        $what = self::whatFor($given['what_for'] ?? null);
        $contact = $given['contact_id'] ?? null;
        if (!is_int($contact) || $contact < 1) {
            throw RuleError::of(400, 'contact_id', "Send 'contact_id', whom to ask.");
        }
        $made = Together::run(static function () use ($given, $contact, $what, $until): array {
            $columns = new Columns();
            [$service] = $columns->service($given['service'] ?? null);
            $person = Deciders::person($service, $contact);
            if ($person === null) {
                throw Deciders::contact($contact) === null
                    ? RuleError::of(404, 'contact', "There is no contact $contact.")
                    : RuleError::of(403, 'decider_not_allowed', 'This person was not named to decide about this API. The super admin can do that.');
            }
            $items = self::items($service, $given['items'] ?? null, $columns);
            self::requireNew($service, $items);

            return self::store($service, $person, $items, Clock::endOf($until), ['what_for' => $what, 'asked_by_id' => Who::id(), 'asked_by' => Who::name()], $columns);
        });
        $question = self::row($made['id']);
        $mailed = $send && self::mail($question, $made['link'], 'ask');

        return ['id' => $made['id'], 'state' => self::OPEN, 'answer_by' => $until, 'mailed' => $mailed, 'mail' => Mail::state(), 'link' => Links::told($made['link'])];
    }

    /** @return array{id:int,link:array} */
    public static function store(int $service, object $person, array $items, string $answerBy, array $more, Columns $columns): array
    {
        $id = (int)DB::table(Tables::QUESTION)->insertGetId($more + [
            'service_id' => $service, 'contact_id' => (int)$person->id, 'items' => self::json($items), 'state' => self::OPEN,
            'answer_by' => $answerBy, 'asked_at' => Clock::now(), 'waits' => false,
        ]);
        ChangeLog::record('decision', "question:$id", YesRecords::name($service, null, $columns), ChangeLog::CREATED, YesRecords::lines([
            'asked' => $person->name, 'what_for' => $more['what_for'] ?? null, 'answer_by' => Clock::dayOf($answerBy), 'items' => count($items),
        ]));

        return ['id' => $id, 'link' => Links::make($id, (int)$person->id, $answerBy)];
    }

    /** @throws RestException */
    private static function whatFor(mixed $text): ?string
    {
        if ($text !== null && !is_string($text)) {
            throw RuleError::of(400, 'what_for', "'what_for' is a text.");
        }
        $text = trim((string)preg_replace('/[\s\p{C}]+/u', ' ', mb_scrub((string)$text)));
        if (mb_strlen($text) > 200) {
            throw RuleError::of(400, 'what_for', "'what_for' has at most 200 characters.");
        }

        return $text === '' ? null : $text;
    }

    /**
     * @return list<array{item:int,who:?string,kind:?string,places:list<string>,ask:?string,was:list<?string>}>
     * @throws RestException
     */
    private static function items(int $service, mixed $given, Columns $columns): array
    {
        if (!is_array($given) || !array_is_list($given) || $given === []) {
            throw RuleError::of(400, 'items', "'items' is a list of {who, kind, columns, ask}.");
        }
        $out = [];
        $places = 0;
        $undecided = [];
        foreach ($given as $one) {
            if (!is_array($one)) {
                throw RuleError::of(400, 'items', "'items' is a list of {who, kind, columns, ask}.");
            }
            if (($one['hours'] ?? null) !== null) {
                throw RuleError::of(400, 'hours', 'Real values for some hours are not available on this server.');
            }
            $more = ($one['who'] ?? null) === null ? self::whatTheyAre($service, $one, $columns) : [self::whatTheyGet($service, $one, $columns)];
            foreach ($more as $item) {
                $places += count($item['places']);
                if ($item['who'] === null) {
                    if (isset($undecided[$item['places'][0]])) {
                        continue;
                    }
                    $undecided[$item['places'][0]] = true;
                } elseif (array_filter($out, static fn (array $o): bool => $o['who'] === $item['who'] && $o['kind'] === $item['kind']) !== []) {
                    throw RuleError::of(400, 'items', 'Ask once for each caller and kind.');
                }
                $out[] = ['item' => count($out) + 1] + $item;
            }
        }
        if (count($undecided) > self::MOST_COLUMNS) {
            throw RuleError::of(400, 'columns', 'Ask about up to ' . self::MOST_COLUMNS . ' undecided columns at once.');
        }
        if (count($out) - count($undecided) > self::MOST_ITEMS || $places > self::MOST_PLACES) {
            throw RuleError::of(400, 'items', 'Ask about up to ' . self::MOST_ITEMS . ' kinds and ' . self::MOST_PLACES . ' columns at once.');
        }

        return $out;
    }

    /** What a caller gets of a kind. */
    private static function whatTheyGet(int $service, array $one, Columns $columns): array
    {
        $who = YesRecords::who($one['who'], $columns);
        if ($who->admin) {
            throw RuleError::of(400, 'who', 'A question is about a role: role:<id> or role:<id>:ai.');
        }
        $kind = $one['kind'] ?? null;
        if (!is_string($kind) || !Catalog::has($kind)) {
            throw RuleError::of(400, 'kind', "'kind' is one of: " . implode(', ', Catalog::ids()) . '.');
        }
        $all = $columns->ofKind($service, $kind, $who);
        $places = isset($one['columns']) ? $columns->named($service, $one['columns']) : $all;
        if ($places === [] || array_diff($places, $all) !== []) {
            throw RuleError::of(400, 'columns', "'columns' are columns of this kind that the caller can read.");
        }

        return self::item((string)$who->key(), $kind, $places, YesRecords::answer($one['ask'] ?? Columns::REAL, $places, $columns), $columns);
    }

    /** What columns are that nobody has decided about: one item for each. @return list<array> */
    private static function whatTheyAre(int $service, array $one, Columns $columns): array
    {
        if (($one['kind'] ?? null) !== null || ($one['ask'] ?? null) !== null) {
            throw RuleError::of(400, 'items', "Without 'who' it is asked what columns are: send 'columns' only.");
        }
        $places = $columns->named($service, $one['columns'] ?? null);
        $waiting = array_column(ColumnGroups::toDecide([$service => (string)$columns->reach->serviceName($service)]), 'class', 'place');
        foreach ($places as $place) {
            if (!array_key_exists($place, $waiting)) {
                throw RuleError::of(400, 'columns', $columns->reach->id($place) . ' does not wait for a decision.');
            }
        }

        return array_map(static fn (string $place): array => ['suggested' => $waiting[$place]] + self::item(null, null, [$place], null, $columns), $places);
    }

    /** @param list<string> $places */
    public static function item(?string $who, ?string $kind, array $places, ?string $ask, Columns $columns): array
    {
        $subject = $who === null ? null : Subject::fromKey($who);

        return ['who' => $who, 'kind' => $kind, 'places' => $places, 'ask' => $ask, 'was' => array_map(static fn (string $place): ?string => $columns->stand($subject, $place), $places)];
    }

    /** @throws RestException 409 when one of these is being asked already */
    public static function requireNew(int $service, array $items): void
    {
        $asked = [];
        foreach (self::waiting()->where('service_id', $service)->get(['id', 'service_id', 'items']) as $row) {
            foreach (self::itemsOf($row) as $item) {
                $asked[self::about($item)] ??= (int)$row->id;
            }
        }
        foreach ($items as $item) {
            if (isset($asked[self::about($item)])) {
                throw RuleError::of(409, 'asked_already', 'This is being asked already.', ['question' => $asked[self::about($item)]]);
            }
        }
    }

    private static function about(array $item): string
    {
        return $item['who'] === null ? 'column ' . $item['places'][0] : "$item[who] $item[kind]";
    }

    /** Questions that wait for a person, and answers that wait for an administrator. */
    private static function waiting(): \Illuminate\Database\Query\Builder
    {
        return DB::table(Tables::QUESTION)->where(static fn ($q) => $q->where(static fn ($q) => $q->where('state', self::OPEN)->where('answer_by', '>=', Clock::now()))
            ->orWhere(static fn ($q) => $q->where('state', self::ANSWERED)->where('waits', true)));
    }

    public static function row(int $id): object
    {
        return DB::table(Tables::QUESTION)->where('id', $id)->first() ?? throw RuleError::of(404, 'question', "There is no question $id.");
    }

    /** The state it is in by the time now. */
    public static function state(object $row): string
    {
        return $row->state === self::OPEN && Clock::seconds($row->answer_by) < now()->getTimestamp() ? self::NO_ANSWER : (string)$row->state;
    }

    /** @throws RestException */
    public static function requireOpen(object $row): void
    {
        $state = self::state($row);
        if ($state !== self::OPEN) {
            throw RuleError::of(409, $state, 'This question is not open any more.');
        }
    }

    /** @return list<array> items with places as Reach has them */
    public static function itemsOf(object $row): array
    {
        $out = [];
        foreach ((array)json_decode((string)$row->items, true) as $item) {
            $item['places'] = array_map(static fn (array $one): string => \DreamFactory\Core\Masking\Support\CallerColumns::place((int)$row->service_id, (string)$one[0], (string)$one[1]), $item['places']);
            $out[] = $item;
        }

        return $out;
    }

    public static function json(array $items): string
    {
        foreach ($items as &$item) {
            $item['places'] = array_map(static fn (string $place): array => array_values(Columns::pair($place)), $item['places']);
        }

        return json_encode($items, JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    }

    /** Sends a link of a question to its person. */
    public static function mail(object $question, #[\SensitiveParameter] array $link, string $text, array $more = []): bool
    {
        $contact = Deciders::contact($link['contact_id']);

        return $contact !== null && Mail::link($contact, $text, $link, $more + self::words($question));
    }

    /** What the texts of e-mails say about a question. */
    public static function words(object $question): array
    {
        return [
            'api' => self::label((int)$question->service_id), 'asker' => $question->asked_by ?? 'An administrator', 'day' => Mail::day(Clock::dayOf($question->answer_by)),
            'for' => $question->what_for === null ? '' : Mail::text('for', ['what' => $question->what_for]),
        ];
    }

    /** What people call an API. */
    public static function label(int $service): string
    {
        $row = DB::table('service')->where('id', $service)->first(['name', 'label']);

        return $row === null ? '' : (trim((string)$row->label) ?: (string)$row->name);
    }

    /**
     * POST question/17/remind and question/17/link {contact_id?}: another link for the person or for who stands in for
     * them, by e-mail or to copy. The server keeps no token, so it is a new link; earlier ones go on.
     *
     * @throws RestException
     */
    public static function again(int $id, array $given, bool $mail): array
    {
        Who::requirePerson();
        $row = self::row($id);
        self::requireOpen($row);
        $person = Deciders::person((int)$row->service_id, (int)$row->contact_id) ?? throw RuleError::of(409, 'not_decider', 'This person does not decide about this API any more.');
        $to = $given['contact_id'] ?? (int)$person->id;
        if (!is_int($to) || !Deciders::mayAnswerFor($person, $to)) {
            throw RuleError::of(400, 'contact_id', 'A link is for the person who was asked, or for who stands in for them.');
        }
        if ($mail && Mail::state() !== \DreamFactory\Core\System\Components\Post::READY) {
            return ['id' => $id, 'mailed' => false, 'mail' => Mail::state()]; // a link nobody gets is not made
        }
        $link = Links::make($id, $to, (string)Clock::read($row->answer_by));
        if (!$mail) {
            return ['id' => $id, 'link' => Links::told($link)];
        }
        $deputy = $to !== (int)$person->id;
        $mailed = self::mail($row, $link, $deputy ? 'deputy' : 'remind', ['person' => $person->name]);
        if ($mailed) {
            DB::table(Tables::QUESTION)->where('id', $id)->update([$deputy ? 'deputy_told_at' : 'reminded_at' => Clock::now()]);
        }

        return ['id' => $id, 'mailed' => $mailed, 'mail' => Mail::state(), 'link' => Links::told($link)];
    }

    /** DELETE question/17: also an answer that still waits for an administrator. @throws RestException */
    public static function withdraw(int $id): array
    {
        Who::requirePerson();

        return DB::transaction(static function () use ($id): array {
            $row = self::row($id);
            $done = self::waiting()->where('id', $id)->update(['state' => self::WITHDRAWN, 'waits' => false]);
            if ($done === 0) {
                self::requireOpen(self::row($id));
                throw RuleError::of(409, (string)$row->state, 'This question is not open any more.');
            }
            ChangeLog::record('decision', "question:$id", YesRecords::name((int)$row->service_id, null, new Columns()), ChangeLog::CHANGED,
                [['field' => 'state', 'old' => $row->state, 'new' => self::WITHDRAWN]]);

            return ['id' => $id, 'state' => self::WITHDRAWN];
        });
    }

    /**
     * GET data_decision?state=&service=&contact=&limit=&offset=
     *
     * @throws RestException
     */
    public static function listed(array $asked): array
    {
        $reach = new Reach();
        $services = $reach->services();
        if (($asked['service'] ?? null) !== null) {
            $id = is_string($asked['service']) ? $reach->serviceId($asked['service']) : null;
            $services = $id === null ? throw RuleError::of(404, 'service', 'There is no such database API that Data Masking covers.') : [$id => $services[$id]];
        }
        $state = $asked['state'] ?? null;
        if ($state !== null && !in_array($state, self::STATES, true)) {
            throw RuleError::of(400, 'state', "'state' is one of: " . implode(', ', self::STATES) . '.');
        }
        [$contact, $limit, $offset] = [self::number($asked, 'contact', 1, PHP_INT_MAX), self::number($asked, 'limit', 1, self::MOST) ?? self::LIMIT, self::number($asked, 'offset', 0, PHP_INT_MAX) ?? 0];
        $query = DB::table(Tables::QUESTION)->whereIn('service_id', array_keys($services))->when($contact !== null, static fn ($q) => $q->where('contact_id', $contact));
        match ($state) {
            null => null,
            self::OPEN => $query->where('state', self::OPEN)->where('answer_by', '>=', Clock::now()),
            self::NO_ANSWER => $query->where(static fn ($q) => $q->where('state', self::NO_ANSWER)
                ->orWhere(static fn ($q) => $q->where('state', self::OPEN)->where('answer_by', '<', Clock::now()))),
            default => $query->where('state', $state),
        };
        $count = (clone $query)->count();
        $rows = $query->orderByDesc('id')->offset($offset)->limit($limit)->get()->all();
        $links = [];
        foreach (array_chunk(array_map(static fn (object $row): int => (int)$row->id, $rows), 500) as $ids) {
            foreach (DB::table(Tables::QUESTION_LINK)->whereIn('question_id', $ids)->orderBy('id')->get(['question_id', 'mailed_at', 'opened_at']) as $link) {
                $links[(int)$link->question_id][] = $link;
            }
        }
        $people = DB::table(Contacts::TABLE . ' as c')->leftJoin(Contacts::TABLE . ' as s', static fn ($join) => $join->on('s.id', '=', 'c.deputy_id')->whereNull('s.removed_at'))
            ->get(['c.id', 'c.name', 's.name as deputy'])->keyBy('id')->all();
        $deciders = [];
        foreach (Deciders::of($services) as $id => $of) {
            $deciders[] = ['service' => $services[$id], 'deciders' => $of];
        }
        $gets = new Gets(AccessRules::stored(), $reach);
        $said = new Said($services, $reach, new Kinds($gets, $reach));

        return [
            'deciders' => $deciders,
            'questions' => array_map(static fn (object $row): array => self::told($row, $links[(int)$row->id] ?? [], $people, $services, $reach), $rows),
            'yes' => self::yes($said->yes(null)),
            'hours' => $said->hours(null),
            'meta' => ['count' => $count, 'offset' => $offset, 'limit' => $limit, 'mail' => Mail::state()],
        ];
    }

    /** Adds how each was said, and whether it is time to ask again. */
    private static function yes(array $said): array
    {
        $rows = YesRecords::open()->get(['id', 'how', 'contact_id', 'question_id', 'until', 'asked_again_at'])->keyBy('id')->all();

        return array_map(static function (array $one) use ($rows): array {
            $row = $rows[$one['id']] ?? null;

            return $one + [
                'how' => $row?->how, 'contact_id' => $row?->contact_id === null ? null : (int)$row->contact_id, 'question' => $row?->question_id === null ? null : (int)$row->question_id,
                'due' => YesRecords::isDue($one['until']), 'asked_again_at' => Clock::iso($row?->asked_again_at),
            ];
        }, $said);
    }

    private static function number(array $asked, string $name, int $least, int $most): ?int
    {
        if (($asked[$name] ?? null) === null || $asked[$name] === '') {
            return null;
        }
        $number = filter_var($asked[$name], FILTER_VALIDATE_INT, ['options' => ['min_range' => $least, 'max_range' => $most]]);

        return $number === false ? throw RuleError::of(400, $name, "'$name' is a number from $least" . ($most === PHP_INT_MAX ? '' : " to $most") . '.') : $number;
    }

    private static function told(object $row, array $links, array $people, array $services, Reach $reach): array
    {
        $first = static function (string $field) use ($links): ?string {
            $times = array_filter(array_map(static fn (object $link): ?string => Clock::iso($link->$field), $links));

            return $times === [] ? null : min($times);
        };
        $answers = array_column((array)json_decode((string)$row->answers, true), null, 'item');
        $person = $people[(int)$row->contact_id] ?? null;

        return [
            'id' => (int)$row->id, 'service' => $services[(int)$row->service_id],
            'contact' => ['contact_id' => (int)$row->contact_id, 'name' => $person?->name, 'deputy' => $person?->deputy],
            'state' => self::state($row), 'what_for' => $row->what_for, 'asked_by' => $row->asked_by, 'asked_at' => Clock::iso($row->asked_at),
            'answer_by' => Clock::dayOf($row->answer_by), 'mailed_at' => $first('mailed_at'), 'opened_at' => $first('opened_at'),
            'reminded_at' => Clock::iso($row->reminded_at), 'deputy_told_at' => Clock::iso($row->deputy_told_at),
            'answered_at' => Clock::iso($row->answered_at), 'answered_by' => $row->answered_by, 'how' => $row->how, 'said_on' => $row->said_on,
            'applied' => $row->state === self::ANSWERED ? !self::waits($row, $answers) && array_filter($answers, static fn (array $a): bool => $a['applied']) !== [] : null,
            'waits_for' => self::waits($row, $answers) ? self::ADMINISTRATOR : null,
            'applied_at' => Clock::iso($row->applied_at), 'applied_by' => $row->applied_by, 'problem' => $row->problem,
            'again' => $row->yes_id === null ? null : (int)$row->yes_id,
            'items' => array_map(static function (array $item) use ($answers, $reach): array {
                $answer = $answers[$item['item']] ?? null;
                $subject = $item['who'] === null ? null : Subject::fromKey($item['who']);

                return [
                    'item' => $item['item'], 'who' => $item['who'], 'role' => $subject?->roleId === null ? null : $reach->roleName($subject->roleId), 'kind' => $item['kind'],
                    'columns' => array_map(Columns::pair(...), $item['places']), 'ask' => $item['ask'],
                    'answer' => $answer['answer'] ?? null, 'why' => $answer['why'] ?? null, 'until' => $answer['until'] ?? null,
                    'applied' => $answer === null ? null : $answer['applied'], 'lapsed' => $answer !== null && self::lapsed($answer),
                ];
            }, self::itemsOf($row)),
        ];
    }

    /** Whether some of an answer still waits for an administrator. */
    public static function waits(object $row, array $answers): bool
    {
        return (bool)$row->waits && array_filter($answers, static fn (array $one): bool => !$one['applied'] && !self::lapsed($one)) !== [];
    }

    /** An answer that nobody put live by its day is over. */
    public static function lapsed(array $answer): bool
    {
        return !$answer['applied'] && Clock::isOver($answer['until'] ?? null);
    }

    private function __construct()
    {
    }
}
