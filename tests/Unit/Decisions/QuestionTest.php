<?php

namespace DreamFactory\Core\Masking\Tests\Unit\Decisions;

use DreamFactory\Core\Masking\Decisions\Answers;
use DreamFactory\Core\Masking\Decisions\Deciders;
use DreamFactory\Core\Masking\Decisions\Mail;
use DreamFactory\Core\Masking\Decisions\Questions;
use DreamFactory\Core\Masking\Decisions\Reminders;
use DreamFactory\Core\Masking\Decisions\YesRecords;
use DreamFactory\Core\Masking\Sheet\Said;
use DreamFactory\Core\Masking\Support\Tables;
use DreamFactory\Core\Masking\Tests\TestCase;
use Illuminate\Support\Carbon;

/** Asking, reminding and asking again, with e-mail and without. */
final class QuestionTest extends TestCase
{
    use PeopleWhoDecide;

    public function testAskedByMail(): void
    {
        $asked = $this->ask([self::email()], ['send' => true, 'answer_by' => '2027-01-06']);
        $this->assertSame(['open', '2027-01-06', true, 'ready', 3, '2027-01-06T22:59:59Z'], [$asked['state'], $asked['answer_by'], $asked['mailed'], $asked['mail'], $asked['link']['contact_id'], $asked['link']['expires_at']]);
        $this->assertSame(['contact_id', 'token', 'expires_at'], array_keys($asked['link']));
        [$to, $subject, $text] = $this->mails[0];
        $this->assertSame(['anna@example.test', 'A question about Claims'], [$to, $subject]);
        $this->assertStringContainsString("https://api.example.test/dreamfactory/dist/#/ask/{$asked['link']['token']}\n", $text);
        $this->assertStringContainsString('User 1 asks you to decide who gets which data of Claims (Reminder letters).', $text);
        $this->assertStringContainsString('by Jan 6, 2027. No answer is a no', $text);
        $this->assertDoesNotMatchRegularExpression('/:[a-z]/', $text, 'every place is filled');
        $stored = json_encode([$this->db()->table(Tables::QUESTION)->get(), $this->db()->table(Tables::QUESTION_LINK)->get()]);
        $this->assertStringNotContainsString($asked['link']['token'], $stored, 'the token is told once');
        $one = Questions::listed(['state' => 'open', 'service' => 'claims', 'contact' => '3'])['questions'][0];
        $this->assertSame(['2026-12-28T10:00:00Z', null, 'Analyst', 'Carl Ode'], [$one['mailed_at'], $one['opened_at'], $one['items'][0]['role'], $one['contact']['deputy']]);
        $this->assertSame([[], []], [Questions::listed(['state' => 'answered'])['questions'], Questions::listed(['contact' => 6])['questions']]);
    }

    /** Without mail and without a scheduler everything goes by hand. */
    public function testByHand(): void
    {
        Mail::$state = 'not_set_up';
        $asked = $this->ask([self::email()], ['send' => true]);
        $this->assertSame([false, 'not_set_up'], [$asked['mailed'], $asked['mail']]);
        $this->assertSame(['id' => $asked['id'], 'mailed' => false, 'mail' => 'not_set_up'], Questions::again($asked['id'], [], true));
        $this->assertSame(1, $this->db()->table(Tables::QUESTION_LINK)->count());
        $link = Questions::again($asked['id'], [], false)['link'];
        $this->assertNotSame($asked['link']['token'], $link['token']);
        $this->assertSame('Anna Berg', Answers::open($asked['link']['token'])['for'], 'the first link goes on');
        $this->assertTrue(Answers::give($link['token'], [['item' => 1, 'answer' => 'covered']])['applied']);
        $this->assertSame([[], 'not_set_up'], [$this->mails, Questions::listed([])['meta']['mail']]);
        Carbon::setTestNow('2027-01-03 10:00:00');
        Reminders::run();
        $this->assertSame([], $this->mails);
    }

    public function testAMailThatDoesNotGoOut(): void
    {
        Mail::$sender = static fn () => throw new \RuntimeException('The mail server could not be reached.');
        $asked = $this->ask([self::email()], ['send' => true]);
        $this->assertSame([false, 'ready'], [$asked['mailed'], $asked['mail']]);
        $this->assertNull(Questions::listed([])['questions'][0]['mailed_at']);
        Carbon::setTestNow('2027-01-02 10:00:00');
        Reminders::run();
        $this->assertNull(Questions::row($asked['id'])->reminded_at, 'it is tried again');
    }

    public function testWhoAndWhatCanBeAsked(): void
    {
        $asks = fn (array $items, array $more = []): array => array_slice($this->refused(fn () => $this->ask($items, $more)), 0, 2);
        $this->assertSame([403, 'decider_not_allowed'], $asks([self::email()], ['contact_id' => 6]));
        $this->assertSame([404, 'contact'], $asks([self::email()], ['contact_id' => 77]));
        $this->assertSame([400, 'contact_id'], $asks([self::email()], ['contact_id' => '3']));
        $this->assertSame([404, 'service'], $asks([self::email()], ['service' => 'nothing']));
        foreach (['2026-12-28', '2027-01-29', 'soon', 5] as $day) {
            $this->assertSame([400, 'answer_by'], $asks([self::email()], ['answer_by' => $day]));
        }
        foreach ([
            'items' => [[], ['x'], [self::email(), self::email()], [['who' => null, 'kind' => 'email', 'columns' => ['claims.misc']]]],
            'who' => [[self::email(['who' => 'admins'])], [self::email(['who' => 'new'])], [self::email(['who' => 4])]],
            'kind' => [[self::email(['kind' => 'shoe_size'])], [self::email(['kind' => null])]],
            'columns' => [[self::email(['columns' => ['members.ssn']])], [self::email(['columns' => ['claims.nothing']])], [self::email(['who' => 'role:2'])], [self::email(['columns' => []])], [['who' => null, 'columns' => ['claims.email']]]],
            'answer' => [[self::email(['ask' => 'held'])], [self::email(['ask' => 'format:year'])]],
            'hours' => [[self::email(['hours' => 4])]],
        ] as $code => $list) {
            foreach ($list as $items) {
                $this->assertSame([400, $code], $asks($items), json_encode($items));
            }
        }
        $this->assertSame([404, 'role'], $asks([self::email(['who' => 'role:77'])]));
        $this->assertSame(0, $this->db()->table(Tables::QUESTION)->count());
        Deciders::name(['service' => 'claims', 'contact_ids' => []]);
        $this->assertSame([403, 'decider_not_allowed'], $asks([self::email()]));
    }

    public function testAskedOnce(): void
    {
        $asked = $this->ask([self::email(), ['who' => null, 'columns' => ['claims.misc']]]);
        foreach ([self::email(['columns' => ['members.email']]), ['who' => null, 'columns' => ['claims.misc']]] as $item) {
            [$status, $code, $context] = $this->refused(fn () => $this->ask([$item]));
            $this->assertSame([409, 'asked_already', $asked['id']], [$status, $code, $context['question']]);
        }
        $this->ask([self::email(['who' => 'role:1:ai'])]);
        Questions::withdraw($asked['id']);
        $this->assertSame([410, 'withdrawn'], array_slice($this->refused(static fn () => Answers::open($asked['link']['token'])), 0, 2));
        $this->assertSame([409, 'withdrawn'], array_slice($this->refused(static fn () => Questions::withdraw($asked['id'])), 0, 2));
        $this->ask([self::email()]);
        $this->assertSame([404, 'question'], array_slice($this->refused(static fn () => Questions::withdraw(77)), 0, 2));
    }

    /** Several columns nobody has decided about are answered one by one, and one may stay open. */
    public function testUndecidedColumns(): void
    {
        $this->db()->table(Tables::COLUMN)->insert(['service_id' => 1, 'table_name' => 'claims', 'column_name' => 'note', 'verdict' => 'review', 'class' => 'free_text_pii', 'tier' => 'free_text', 'score' => 50, 'source' => 'detected', 'db_type' => 'text', 'ordinal' => 5]);
        $this->fresh();
        $asked = $this->ask([['who' => null, 'columns' => ['claims.misc', ['table' => 'claims', 'column' => 'note'], 'claims.misc']]]);
        $this->assertCount(2, Answers::open($asked['link']['token'])['items']);
        $this->assertCount(1, Answers::give($asked['link']['token'], [['item' => 2, 'answer' => 'kind:special_category']])['items']);
        $this->assertSame(['special_category', 'phone'], [$this->db()->table(Tables::COLUMN)->where('column_name', 'note')->value('class'), $this->db()->table(Tables::COLUMN)->where('column_name', 'misc')->value('class')]);
        $this->assertSame('review', $this->db()->table(Tables::COLUMN)->where('column_name', 'misc')->value('verdict'));
    }

    /** Half-way to the person, a day before the end to the deputy, each once. */
    public function testReminders(): void
    {
        $asked = $this->ask([self::email()], ['answer_by' => '2027-01-06']); // half-way is Jan 2, 04:29:59 UTC
        foreach (['2027-01-02 04:00:00' => 0, '2027-01-02 04:35:00' => 1, '2027-01-03 00:00:00' => 1, '2027-01-05 22:59:00' => 1, '2027-01-05 23:05:00' => 2, '2027-01-06 12:00:00' => 2] as $time => $mails) {
            Carbon::setTestNow($time);
            Reminders::run();
            Reminders::run();
            $this->assertCount($mails, $this->mails, $time);
        }
        $this->assertSame(['anna@example.test', 'carl@example.test'], array_column($this->mails, 0));
        $this->assertStringContainsString('You stand in for Anna Berg', $this->mails[1][2]);
        preg_match('~/ask/(\S+)~', $this->mails[1][2], $m);
        $this->assertSame('Carl Ode', Answers::open($m[1])['for']);
        $this->assertSame([1, 1], [Said::asked()[1], count(Questions::listed(['state' => 'open'])['questions'])]);
        Carbon::setTestNow('2027-01-07 00:00:00');
        $this->assertSame([[], 'no_answer'], [Said::asked(), Questions::listed(['state' => 'no_answer'])['questions'][0]['state']], 'before anything has run');
        Reminders::run();
        $this->assertSame('no_answer', Questions::row($asked['id'])->state);
        $this->assertCount(2, $this->mails);
    }

    public function testRemindedByHand(): void
    {
        $asked = $this->ask([self::email()]);
        $this->assertTrue(Questions::again($asked['id'], [], true)['mailed']);
        $this->assertTrue(Questions::again($asked['id'], ['contact_id' => 5], true)['mailed']);
        $this->assertSame(['Still open: a question about Claims', 'A question about Claims, for Anna Berg'], array_column($this->mails, 1));
        $this->assertSame([400, 'contact_id'], array_slice($this->refused(static fn () => Questions::again($asked['id'], ['contact_id' => 6], true)), 0, 2));
        Carbon::setTestNow('2027-01-04 12:00:00');
        Reminders::run();
        $this->assertCount(2, $this->mails, 'both have been told');
    }

    /** Two weeks before its day an answer is asked for again, once; nothing ends. */
    public function testAskedAgain(): void
    {
        $asked = $this->ask([self::email()]);
        Answers::give($asked['link']['token'], [['item' => 1, 'answer' => 'real', 'why' => 'Letters', 'until' => '2027-03-31']]);
        $this->mails = [];
        Carbon::setTestNow('2027-03-16 22:59:00');
        Reminders::run();
        $this->assertSame([[], false], [$this->mails, Questions::listed([])['yes'][0]['due']]);
        Carbon::setTestNow('2027-03-16 23:00:00');
        Reminders::run();
        Reminders::run();
        $this->assertCount(1, $this->mails);
        $this->assertStringContainsString('on Dec 28, 2026 Anna Berg decided who gets which data of Claims, until Mar 31, 2027.', $this->mails[0][2]);
        $listed = Questions::listed([]);
        $this->assertSame(['Production', 'open', '2027-03-31', $listed['yes'][0]['id'], true], [$listed['questions'][0]['asked_by'], $listed['questions'][0]['state'], $listed['questions'][0]['answer_by'], $listed['questions'][0]['again'], $listed['yes'][0]['due']]);
        Carbon::setTestNow('2027-04-02 10:00:00');
        Reminders::run();
        $this->assertSame(['real', 1, true], [$this->gets('role:1', 'claims', 'email'), YesRecords::open()->count(), Questions::listed([])['yes'][0]['due']], 'the date ends nothing');
    }

    public function testAskedAgainAndAnswered(): void
    {
        $asked = $this->ask([self::email()]);
        Answers::give($asked['link']['token'], [['item' => 1, 'answer' => 'real', 'why' => 'Letters', 'until' => '2027-01-05']]);
        Reminders::run();
        preg_match('~/ask/(\S+)~', end($this->mails)[2], $m);
        $this->assertTrue(Answers::give($m[1], [['item' => 1, 'answer' => 'real', 'why' => 'Still letters', 'until' => null]])['applied']);
        $yes = Questions::listed([])['yes'];
        $this->assertSame([1, 'Still letters', null, false], [count($yes), $yes[0]['why'], $yes[0]['until'], $yes[0]['due']]);
        $this->assertSame(2, $this->db()->table(Tables::YES)->count(), 'the first is kept');
    }

    /** Where nobody decides, or the setting was changed by hand, it is for the administrators. */
    public function testNotAskedAgain(): void
    {
        YesRecords::make(['who' => 'role:1', 'service' => 'claims', 'kind' => 'email', 'answer' => 'real', 'why' => 'Letters', 'until' => '2027-01-02']);
        YesRecords::make(['who' => 'admins', 'service' => 'claims', 'kind' => 'email', 'answer' => 'real', 'why' => 'Support', 'until' => '2027-01-02']);
        $this->cover([['claims', 'email']]);
        Reminders::run();
        Deciders::name(['service' => 'claims', 'contact_ids' => []]);
        Reminders::run();
        $this->assertSame([[], [true, true]], [$this->mails, array_column(Questions::listed([])['yes'], 'due')]);
    }

    public function testTheListIsChecked(): void
    {
        foreach (['state' => 'maybe', 'contact' => 'x', 'limit' => '0', 'offset' => '-1'] as $name => $wrong) {
            $this->assertSame([400, $name], array_slice($this->refused(static fn () => Questions::listed([$name => $wrong])), 0, 2));
        }
        $this->assertSame([404, 'service'], array_slice($this->refused(static fn () => Questions::listed(['service' => 'nothing'])), 0, 2));
        foreach (['role:1', 'role:3'] as $who) {
            $this->ask([self::email(['who' => $who])]);
        }
        $page = Questions::listed(['limit' => '1', 'offset' => '1']);
        $this->assertSame([2, 1, 'role:1'], [$page['meta']['count'], count($page['questions']), $page['questions'][0]['items'][0]['who']]);
    }
}
