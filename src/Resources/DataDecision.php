<?php

namespace DreamFactory\Core\Masking\Resources;

use DreamFactory\Core\Exceptions\RestException;
use DreamFactory\Core\Masking\Decisions\Answers;
use DreamFactory\Core\Masking\Decisions\Deciders;
use DreamFactory\Core\Masking\Decisions\Questions;
use DreamFactory\Core\Masking\Decisions\YesRecords;
use DreamFactory\Core\Masking\Support\Tables;
use DreamFactory\Core\System\Components\RuleError;
use DreamFactory\Core\System\Resources\TellsOnce;
use DreamFactory\Core\Utility\LoginAttemptLimiter;
use DreamFactory\Core\Utility\ResponseFactory;

/**
 * system/data_decision: who decides about the data of an API, what they were asked and what they said.
 *
 * `open` and `answer` take the token of a question and no session (access_exceptions of the system service). POST
 * requests raise no events, as they carry or are answered with a token.
 */
class DataDecision extends DataRuleResource
{
    use TellsOnce;

    /** Paths that take the token of a question and no session (access_exceptions of the system service in df-system). */
    public const OPEN = 'open';
    public const ANSWER = 'answer';

    private const CREATED = 201;

    public static function available(): bool
    {
        return class_exists('DreamFactory\\Core\\System\\Components\\AllOrNothing') && Tables::haveDecisions();
    }

    protected function handleGET()
    {
        $this->requireSetUp();
        if ($this->path() !== '') {
            throw $this->nothing();
        }
        $asked = [];
        foreach (['state', 'service', 'contact', 'limit', 'offset'] as $name) {
            $asked[$name] = $this->request->getParameter($name);
        }

        return Questions::listed(array_filter($asked, static fn (mixed $value): bool => $value !== null && $value !== ''));
    }

    protected function handlePUT()
    {
        $this->requireSetUp();

        return $this->path() === 'decider' ? Deciders::name($this->payload()) : throw $this->nothing();
    }

    protected function handlePOST()
    {
        $path = $this->path();
        if (in_array($path, [self::OPEN, self::ANSWER], true)) {
            static::requireThere();

            return $this->byLink($path);
        }
        $this->requireSetUp();
        if (preg_match('~^question/([1-9]\d{0,17})/(remind|link|record|apply)$~D', $path, $m) === 1) {
            $id = (int)$m[1];

            return match ($m[2]) {
                'remind' => Questions::again($id, $this->payload(), true),
                'link' => Questions::again($id, $this->payload(), false),
                'record' => Answers::record($id, $this->payload()),
                'apply' => Answers::apply($id),
            };
        }

        return match ($path) {
            'question' => ResponseFactory::create(Questions::ask($this->payload()), null, self::CREATED),
            'yes' => ResponseFactory::create(YesRecords::make($this->payload()), null, self::CREATED),
            default => throw $this->nothing(),
        };
    }

    protected function handleDELETE()
    {
        $this->requireSetUp();
        if (preg_match('~^(question|yes)/([1-9]\d{0,17})$~D', $this->path(), $m) !== 1) {
            throw $this->nothing();
        }

        return $m[1] === 'question' ? Questions::withdraw((int)$m[2]) : YesRecords::end((int)$m[2]);
    }

    /** @throws RestException */
    private function byLink(string $path): array
    {
        $given = $this->payload();
        $token = $given['token'] ?? null;
        if ($this->request->getParameter('token') !== null || !is_string($token) || $token === '') {
            throw RuleError::of(400, 'token', "Send 'token' in the body of the request, not in the address.");
        }
        // counted per client address, together with failed sign-ins; a question that is over is no failed attempt
        $answer = LoginAttemptLimiter::attempt(null, static fn (): array|false => $path === self::OPEN ? Answers::open($token) : Answers::give($token, $given['answers'] ?? null));

        return $answer ?: throw RuleError::of(404, 'none', 'There is no such link. Check that it was copied as a whole.');
    }

    private function path(): string
    {
        return trim((string)$this->resourcePath, '/');
    }

    private function payload(): array
    {
        $given = $this->getPayloadData();

        return is_array($given) ? $given : [];
    }

    private function nothing(): RestException
    {
        return RuleError::of(404, 'not_found', "There is nothing at '{$this->name}/{$this->resourcePath}'.");
    }

    protected function getApiDocPaths()
    {
        $base = '/' . strtolower($this->name);
        $by = camelize($this->getServiceName());
        $text = static fn (string $description = '', array $more = []): array => array_filter(['type' => 'string', 'description' => $description]) + $more;
        $object = static fn (array $properties = [], array $required = []): array => array_filter(['type' => 'object', 'properties' => $properties, 'required' => $required]);
        $list = static fn (array $items): array => ['type' => 'array', 'items' => $items];
        $body = static fn (array $schema): array => ['required' => true, 'content' => ['application/json' => ['schema' => $schema]]];
        $does = static fn (string $id, string $summary, string $description, ?array $given = null, array $more = [], int $status = 200): array => array_filter([
            'summary' => $summary, 'description' => $description, 'operationId' => $id, 'parameters' => $more, 'requestBody' => $given,
        ]) + ['responses' => [(string)$status => ['description' => 'Done', 'content' => ['application/json' => ['schema' => $object()]]]]];
        $id = [['name' => 'id', 'in' => 'path', 'required' => true, 'schema' => ['type' => 'integer']]];
        $query = static fn (string $name, array $schema, string $description): array => ['name' => $name, 'in' => 'query', 'schema' => $schema, 'description' => $description];
        $integer = ['type' => 'integer'];
        $day = static fn (string $description): array => $text($description . ' A day such as 2027-03-31.', ['nullable' => true]);
        $answers = $list($object([
            'item' => $integer, 'answer' => $text('real, covered or format:<format>; for an undecided column kind:<kind> or not_personal.'),
            'why' => $text('Needed with real.'), 'until' => $day('When to ask again; null: never.'),
        ], ['item', 'answer']));
        $who = 'For administrators without a role. ';

        return [
            $base => ['get' => $does("get{$by}DataDecisions", 'Who decides, questions, answers and their reasons.', $who . 'The latest questions first.', null, [
                $query('state', $text('', ['enum' => Questions::STATES]), 'Only questions in this state.'), $query('service', $text(), 'Only this API.'),
                $query('contact', $integer, 'Only questions to this contact.'), $query('limit', $integer, 'Questions in the answer.'), $query('offset', $integer, 'Questions to skip.'),
            ])],
            "$base/decider" => ['put' => $does("set{$by}DataDeciders", 'Say who decides about an API.', 'For the super admin. Each of them may answer alone. An empty list: the administrators decide.',
                $body($object(['service' => $text(), 'contact_ids' => $list($integer)], ['service', 'contact_ids'])))],
            "$base/question" => ['post' => $does("create{$by}DataQuestion", 'Ask somebody who decides.', $who . 'The token of the link is in this answer only. No answer by the day is a no.', $body($object([
                'service' => $text(), 'contact_id' => $integer, 'what_for' => $text(), 'answer_by' => $day('1 to 31 days from now, 7 when nothing is sent.'), 'send' => ['type' => 'boolean', 'description' => 'Send the link by e-mail.'],
                'items' => $list($object(['who' => $text('role:<id> or role:<id>:ai; null to ask what undecided columns are.', ['nullable' => true]), 'kind' => $text('', ['nullable' => true]), 'columns' => $list($text('claim.email')), 'ask' => $text('What is asked for.')])),
            ], ['service', 'contact_id', 'items'])), [], self::CREATED)],
            "$base/question/{id}" => ['delete' => $does("delete{$by}DataQuestion", 'Take a question back.', $who . 'Also an answer that waits for an administrator.', null, $id)],
            "$base/question/{id}/remind" => ['post' => $does("remind{$by}DataQuestion", 'Send another link by e-mail.', $who . 'With contact_id to who stands in for the person.', $body($object(['contact_id' => $integer])), $id)],
            "$base/question/{id}/link" => ['post' => $does("link{$by}DataQuestion", 'Get another link to copy.', $who . 'Earlier links go on.', $body($object(['contact_id' => $integer])), $id)],
            "$base/question/{id}/record" => ['post' => $does("record{$by}DataAnswer", 'Write down an answer that came another way.', $who . 'It acts at once, with the rights of who writes it down.',
                $body($object(['answers' => $answers, 'said_by' => $integer, 'said_on' => $day('When it was said.'), 'how' => $text('', ['enum' => Answers::HOW])], ['answers', 'how'])), $id)],
            "$base/question/{id}/apply" => ['post' => $does("apply{$by}DataAnswer", 'Put an answer live.', 'An answer that gives more than now waits for an administrator who may make this change by hand.', null, $id)],
            "$base/yes" => ['post' => $does("create{$by}DataYes", 'Say why somebody gets a kind of data the way they do.', $who . 'With apply it is also set, real values by the super admin only.', $body($object([
                'who' => $text('role:<id>, role:<id>:ai, admins or admins:ai'), 'service' => $text(), 'kind' => $text(), 'answer' => $text('real, covered or format:<format>'), 'why' => $text('Needed with real.'),
                'until' => $day('When to ask again; a year from now when nothing is sent, null: never.'), 'columns' => $list($text('Only these columns of the kind.')), 'apply' => ['type' => 'boolean'],
            ], ['who', 'service', 'kind', 'answer'])), [], self::CREATED)],
            "$base/yes/{id}" => ['delete' => $does("delete{$by}DataYes", 'End such a record.', $who . 'The setting stays.', null, $id)],
            "$base/" . self::OPEN => ['post' => $does("open{$by}DataQuestion", 'The question of a link.', 'Needs no session. Holds no values of the database, only made-up examples. 410 when the question is answered, expired or withdrawn.', $body($object(['token' => $text()], ['token'])))],
            "$base/" . self::ANSWER => ['post' => $does("answer{$by}DataQuestion", 'Answer the question of a link.', 'Needs no session. What gives the same or less than now acts at once, what gives more waits for an administrator.', $body($object(['token' => $text(), 'answers' => $answers], ['token', 'answers'])))],
        ];
    }
}
