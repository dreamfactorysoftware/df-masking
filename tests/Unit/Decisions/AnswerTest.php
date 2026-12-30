<?php

namespace DreamFactory\Core\Masking\Tests\Unit\Decisions;

use DreamFactory\Core\Masking\Decisions\Answers;
use DreamFactory\Core\Masking\Decisions\Deciders;
use DreamFactory\Core\Masking\Decisions\Questions;
use DreamFactory\Core\Masking\Resources\Handlers\CallersHandler;
use DreamFactory\Core\Masking\Support\Tables;
use DreamFactory\Core\Masking\Tests\TestCase;
use Illuminate\Support\Carbon;

/** What follows from an answer: at once when it gives no more than now, else with one press of an administrator. */
final class AnswerTest extends TestCase
{
    use PeopleWhoDecide;

    private static function real(int $item = 1, array $more = []): array
    {
        return $more + ['item' => $item, 'answer' => 'real', 'why' => 'Letters need the full address', 'until' => '2027-03-31'];
    }

    public function testMoreThanNowWaitsForAnAdministrator(): void
    {
        $this->cover();
        $asked = $this->ask([self::email()]);
        $before = $this->settings();
        $this->nobody();
        $answer = Answers::give($asked['link']['token'], [self::real()]);
        $this->assertSame(['applied' => false, 'waits_for' => 'administrator', 'items' => [['item' => 1, 'from' => 'covered', 'to' => 'real', 'applied' => false]], 'asked_again' => '2027-03-31'], $answer);
        $this->assertSame($before, $this->settings());
        $this->assertSame(0, $this->db()->table(Tables::YES)->count(), 'nothing is so yet');

        $this->actAs(1);
        $one = Questions::listed([])['questions'][0];
        $this->assertSame(['answered', false, 'administrator', 'Anna Berg', 'link', 'real', 'Letters need the full address'],
            [$one['state'], $one['applied'], $one['waits_for'], $one['answered_by'], $one['how'], $one['items'][0]['answer'], $one['items'][0]['why']]);

        $this->notSuper();
        $this->assertSame([403, 'super_admin'], array_slice($this->refused(static fn () => Answers::apply($asked['id'])), 0, 2));
        $this->assertSame('covered', $this->gets('role:1', 'claims', 'email'));
        $this->actAs(1);
        $this->assertSame([true, 'real'], [($made = Answers::apply($asked['id']))['applied'], $made['items'][0]['to']]);
        $this->assertSame(['real', 'covered', 'covered'], [$this->gets('role:1', 'claims', 'email'), $this->gets('role:1', 'members', 'email'), $this->gets('role:1', 'members', 'born')], 'only what was asked');
        $listed = Questions::listed([]);
        $this->assertSame([true, null, 'User 1'], [$listed['questions'][0]['applied'], $listed['questions'][0]['waits_for'], $listed['questions'][0]['applied_by']]);
        $this->assertSame(['Anna Berg', 'Letters need the full address', '2027-03-31', 1, 1, true, $asked['id']], [$listed['yes'][0]['by'], $listed['yes'][0]['why'], $listed['yes'][0]['until'],
            $listed['yes'][0]['columns'], $listed['yes'][0]['found_since'], $listed['yes'][0]['still_so'], $listed['yes'][0]['question']]);
        $entry = $this->db()->table(Tables::ACTIVITY)->where('kind', 'access')->orderByDesc('id')->first();
        $this->assertSame('Anna Berg, put live by User 1', $entry->actor);
        $this->assertSame([409, 'nothing_waits'], array_slice($this->refused(static fn () => Answers::apply($asked['id'])), 0, 2));
    }

    public function testTheSameOrLessActsAtOnceInTheNameOfThePerson(): void
    {
        $asked = $this->ask([self::email()]); // the dashboard gets it real
        $this->nobody();
        $answer = Answers::give($asked['link']['token'], [['item' => 1, 'answer' => 'covered']]);
        $this->assertSame([true, [['item' => 1, 'from' => 'real', 'to' => 'covered', 'applied' => true]], null], [$answer['applied'], $answer['items'], $answer['asked_again']]);
        $this->assertSame(['covered', 'real', 'real'], [$this->gets('role:1', 'claims', 'email'), $this->gets('role:1', 'members', 'email'), $this->gets('role:3', 'claims', 'email')]);
        $entry = $this->db()->table(Tables::ACTIVITY)->where('kind', 'access')->orderByDesc('id')->first();
        $this->assertSame(['Anna Berg', null, 'answer'], [$entry->actor, $entry->actor_id, json_decode($entry->meta, true)['origin'] ?? null]);
    }

    /** Real stays real: a yes with a reason, and nothing to put live. */
    public function testAYesToWhatIsSo(): void
    {
        $asked = $this->ask([self::email()]);
        $before = $this->settings();
        $this->assertTrue(Answers::give($asked['link']['token'], [self::real()])['applied']);
        $this->assertSame([$before[0], $before[2]], [$this->settings()[0], $this->settings()[2]]);
        $this->assertSame(['real', 'link'], [$this->db()->table(Tables::YES)->value('answer'), $this->db()->table(Tables::YES)->value('how')]);
    }

    /** A form that shows more of the value waits as well, one that shows less does not. */
    public function testFormatsThatShowMoreWait(): void
    {
        $this->cover([['members', 'born']]);
        $item = ['who' => 'role:1', 'kind' => 'date_of_birth', 'columns' => ['members.born'], 'ask' => 'format:year_month'];
        $asked = $this->ask([$item]);
        $answer = Answers::give($asked['link']['token'], [['item' => 1, 'answer' => 'format:year_month']]);
        $this->assertSame([false, 'covered'], [$answer['applied'], $this->gets('role:1', 'members', 'born')]);
        // it gives no real values, so whoever may change the setting may put it live
        $this->notSuper();
        $this->assertTrue(Answers::apply($asked['id'])['applied']);
        $this->assertSame('format:year_month', $this->gets('role:1', 'members', 'born'));

        $asked = $this->ask([['ask' => 'format:redact'] + $item]);
        $this->assertTrue(Answers::give($asked['link']['token'], [['item' => 1, 'answer' => 'format:redact']])['applied']);
        $this->assertSame('format:redact', $this->gets('role:1', 'members', 'born'));
    }

    /** One part acts, the other waits, also when both are about the same role. */
    public function testPartOfAnAnswer(): void
    {
        $this->cover([['claims', 'email']]);
        $asked = $this->ask([self::email(), ['who' => 'role:1', 'kind' => 'date_of_birth', 'columns' => ['members.born'], 'ask' => 'real']]);
        $answer = Answers::give($asked['link']['token'], [self::real(), ['item' => 2, 'answer' => 'covered']]);
        $this->assertSame([false, true], array_column($answer['items'], 'applied'));
        $this->assertSame(['covered', 'covered'], [$this->gets('role:1', 'claims', 'email'), $this->gets('role:1', 'members', 'born')]);
        $this->assertTrue(Answers::apply($asked['id'])['applied']);
        $this->assertSame(['real', 'covered'], [$this->gets('role:1', 'claims', 'email'), $this->gets('role:1', 'members', 'born')]);
        $this->assertSame([true, true], array_column(Questions::listed([])['questions'][0]['items'], 'applied'));
    }

    public function testNothingBesidesWhatWasAsked(): void
    {
        $this->cover();
        $asked = $this->ask([self::email()]);
        $before = $this->settings();
        foreach ([
            'answers' => [[self::real(2)], [self::real(), self::real()], [], 'real', [['item' => '1', 'answer' => 'covered']]],
            'answer' => [[['item' => 1, 'answer' => 'kind:email']], [['item' => 1, 'answer' => 'not_personal']], [['item' => 1, 'answer' => 'format:year_month']], [['item' => 1, 'answer' => 'held']], [['item' => 1]]],
            'why' => [[self::real(1, ['why' => ' '])], [self::real(1, ['why' => str_repeat('a', 201)])]],
            'until' => [[self::real(1, ['until' => '2026-12-28'])], [self::real(1, ['until' => '2029-01-01'])], [self::real(1, ['until' => 'soon'])]],
        ] as $code => $list) {
            foreach ($list as $answers) {
                $this->assertSame([400, $code], array_slice($this->refused(static fn () => Answers::give($asked['link']['token'], $answers)), 0, 2), json_encode($answers));
            }
        }
        // other names in the answer count for nothing
        Answers::give($asked['link']['token'], [['item' => 1, 'answer' => 'covered', 'who' => 'role:2', 'service' => 'x', 'columns' => ['members.ssn'], 'kind' => 'national_id']]);
        $this->assertSame([$before[0], $before[2]], [$this->settings()[0], $this->settings()[2]]);
    }

    /** A column found later is not in a yes, nor changed by it. */
    public function testAColumnThatCameSince(): void
    {
        $asked = $this->ask([['columns' => null] + self::email()]);
        $this->db()->table(Tables::COLUMN)->insert(['service_id' => 1, 'table_name' => 'claims', 'column_name' => 'second_email', 'verdict' => 'masked', 'class' => 'email', 'tier' => 'identity', 'score' => 90, 'source' => 'detected', 'db_type' => 'varchar(90)', 'ordinal' => 9]);
        $this->fresh();
        Answers::give($asked['link']['token'], [['item' => 1, 'answer' => 'covered']]);
        $this->assertSame(['covered', 'covered', 'real'], [$this->gets('role:1', 'claims', 'email'), $this->gets('role:1', 'members', 'email'), $this->gets('role:1', 'claims', 'second_email')]);
    }

    public function testOneOfTwoAnswersActs(): void
    {
        $asked = $this->ask([self::email()]);
        $other = Questions::again($asked['id'], ['contact_id' => 5], false);
        $this->assertTrue(Answers::give($other['link']['token'], [['item' => 1, 'answer' => 'covered']])['applied']);
        [$status, $code, $context] = $this->refused(static fn () => Answers::give($asked['link']['token'], [self::real()]));
        $this->assertSame([410, 'answered', 'Carl Ode'], [$status, $code, $context['by']]);
        $this->assertSame([410, 'answered'], array_slice($this->refused(static fn () => Answers::open($asked['link']['token'])), 0, 2));
        $this->assertSame('covered', $this->gets('role:1', 'claims', 'email'));
        $this->assertSame(1, $this->db()->table(Tables::YES)->count());
    }

    /** Between reading the question and writing the answer somebody else was faster. */
    public function testTheQuestionIsClosedOnce(): void
    {
        $asked = $this->ask([self::email()]);
        $question = Questions::row($asked['id']);
        $close = new \ReflectionMethod(Answers::class, 'close');
        $close->invoke(null, $question, []);
        $this->assertSame([410, 'answered'], array_slice($this->refused(static fn () => $close->invoke(null, $question, [])), 0, 2));
    }

    public function testNotWhenItWasChangedSince(): void
    {
        $asked = $this->ask([self::email()]);
        $this->cover([['claims', 'email']]);
        $before = $this->settings();
        [$status, $code, $context] = $this->refused(static fn () => Answers::give($asked['link']['token'], [self::real()]));
        $this->assertSame([409, 'changed', [['item' => 1, 'table' => 'claims', 'column' => 'email', 'now' => 'covered']]], [$status, $code, $context['now']]);
        $this->assertSame($before, $this->settings());
        $one = Questions::listed([])['questions'][0];
        $this->assertSame(['open', 'changed'], [$one['state'], $one['problem']]);
        $this->refused(static fn () => Answers::give($asked['link']['token'], [self::real()]));
        $this->assertSame(['alex@example.test'], array_column($this->mails, 0), 'the administrator is told, once');
        $this->assertStringContainsString('changed since you asked', $this->mails[0][2]);
    }

    /** What waits is checked again when it is put live. */
    public function testChangedWhileItWaited(): void
    {
        $this->cover([['claims', 'email']]);
        $asked = $this->ask([self::email()]);
        Answers::give($asked['link']['token'], [self::real()]);
        (new CallersHandler())->patch(['changes' => [['who' => 'role:1', 'columns' => [['service' => 'claims', 'table' => 'claims', 'column' => 'email', 'values' => 'masked', 'format' => 'initial']]]]]);
        $this->fresh();
        $this->assertSame([409, 'changed'], array_slice($this->refused(static fn () => Answers::apply($asked['id'])), 0, 2));
        $this->assertSame('format:initial', $this->gets('role:1', 'claims', 'email'));
        $this->assertSame('administrator', Questions::listed([])['questions'][0]['waits_for']);
    }

    public function testNotWhenThePersonOrTheRoleIsGone(): void
    {
        $asked = $this->ask([self::email(), self::email(['who' => 'role:3'])]);
        $said = [self::real(), self::real(2)];
        Deciders::name(['service' => 'claims', 'contact_ids' => []]);
        $this->assertSame([409, 'not_decider'], array_slice($this->refused(static fn () => Answers::give($asked['link']['token'], $said)), 0, 2));
        Deciders::name(['service' => 'claims', 'contact_ids' => [3]]);
        $this->db()->table('role')->where('id', 3)->delete();
        $this->fresh();
        $this->assertSame([409, 'gone'], array_slice($this->refused(static fn () => Answers::give($asked['link']['token'], $said)), 0, 2));
    }

    /** Whoever does not stand in any more cannot answer with an old link. */
    public function testADeputyWhoIsNoneAnyMore(): void
    {
        $asked = $this->ask([self::email()]);
        $link = Questions::again($asked['id'], ['contact_id' => 5], false)['link'];
        $this->assertSame(['Carl Ode', 'Anna Berg'], [($open = Answers::open($link['token']))['for'], $open['instead_of']]);
        $this->db()->table('system_contact')->where('id', 3)->update(['deputy_id' => null]);
        $this->assertSame([409, 'not_decider'], array_slice($this->refused(static fn () => Answers::give($link['token'], [self::real()])), 0, 2));
    }

    public function testNoAnswerIsANo(): void
    {
        $asked = $this->ask([self::email()], ['answer_by' => '2026-12-30']);
        Carbon::setTestNow('2026-12-30 22:59:59'); // the last second of the day in the zone of the server
        $this->assertSame('Anna Berg', Answers::open($asked['link']['token'])['for']);
        Carbon::setTestNow('2026-12-30 23:00:00');
        $before = $this->settings();
        foreach ([static fn () => Answers::open($asked['link']['token']), static fn () => Answers::give($asked['link']['token'], [['item' => 1, 'answer' => 'covered']])] as $do) {
            $this->assertSame([410, 'expired'], array_slice($this->refused($do), 0, 2));
        }
        $this->assertSame([$before, 'no_answer'], [$this->settings(), Questions::listed([])['questions'][0]['state']]);
    }

    public function testAnAnswerThatWaitsLapses(): void
    {
        $this->cover([['claims', 'email']]);
        $asked = $this->ask([self::email()]);
        Answers::give($asked['link']['token'], [self::real(1, ['until' => '2027-01-10'])]);
        Carbon::setTestNow('2027-01-10 22:00:00');
        $this->assertSame('administrator', Questions::listed([])['questions'][0]['waits_for']);
        Carbon::setTestNow('2027-01-10 23:00:00');
        $one = Questions::listed([])['questions'][0];
        $this->assertSame([null, false, true], [$one['waits_for'], $one['applied'], $one['items'][0]['lapsed']]);
        $this->assertSame([409, 'lapsed'], array_slice($this->refused(static fn () => Answers::apply($asked['id'])), 0, 2));
        $this->assertSame('covered', $this->gets('role:1', 'claims', 'email'));
    }

    public function testAnAnswerThatWaitsIsTakenBack(): void
    {
        $this->cover([['claims', 'email']]);
        $asked = $this->ask([self::email()]);
        Answers::give($asked['link']['token'], [self::real()]);
        $this->assertSame([409, 'asked_already'], array_slice($this->refused(fn () => $this->ask([self::email()])), 0, 2));
        $this->assertSame('withdrawn', Questions::withdraw($asked['id'])['state']);
        $this->assertSame([409, 'nothing_waits'], array_slice($this->refused(static fn () => Answers::apply($asked['id'])), 0, 2));
        $this->ask([self::email()]);
    }

    public function testAnAnswerThatWasToldToAnAdministrator(): void
    {
        $this->cover([['claims', 'email']]);
        $asked = $this->ask([self::email()]);
        $given = ['answers' => [self::real()], 'said_by' => 3, 'said_on' => '2026-12-28', 'how' => 'phone'];
        $before = $this->settings();
        $this->notSuper();
        $this->assertSame([403, 'super_admin'], array_slice($this->refused(static fn () => Answers::record($asked['id'], $given)), 0, 2));
        $this->assertSame([$before, 'open'], [$this->settings(), Questions::row($asked['id'])->state]);
        $this->actAs(1);
        foreach (['how' => 'letter', 'said_on' => '2026-12-29', 'said_by' => 'Anna'] as $field => $wrong) {
            $this->assertSame([400, $field], array_slice($this->refused(static fn () => Answers::record($asked['id'], [$field => $wrong] + $given)), 0, 2));
        }
        $this->assertSame([409, 'not_decider'], array_slice($this->refused(static fn () => Answers::record($asked['id'], ['said_by' => 6] + $given)), 0, 2));
        $this->assertTrue(Answers::record($asked['id'], $given)['applied']);
        $this->assertSame('real', $this->gets('role:1', 'claims', 'email'));
        $listed = Questions::listed([]);
        $this->assertSame(['Anna Berg, told to User 1', 'phone', 'Anna Berg, told to User 1'], [$listed['questions'][0]['answered_by'], $listed['questions'][0]['how'], $listed['yes'][0]['by']]);
    }

    /** What a column is: a kind for everybody at once, "not personal" waits where somebody gets it covered. */
    public function testWhatColumnsAre(): void
    {
        $asked = $this->ask([['who' => null, 'kind' => null, 'columns' => ['claims.misc']]]);
        $open = Answers::open($asked['link']['token']);
        $this->assertSame(['phone', 'kind:phone', 'undecided'], [$open['items'][0]['suggested'], $open['items'][0]['answers'][0]['answer'], $open['items'][0]['today']]);
        $this->nobody();
        $this->assertTrue(Answers::give($asked['link']['token'], [['item' => 1, 'answer' => 'kind:email']])['applied']);
        $row = $this->db()->table(Tables::COLUMN)->where('column_name', 'misc')->first();
        $this->assertSame(['masked', 'email', 'admin', 'Anna Berg', null], [$row->verdict, $row->class, $row->source, $row->decided_by, $row->decided_by_id]);
    }

    public function testNotPersonalWaitsWhileItIsHeldForSomebody(): void
    {
        (new CallersHandler())->patch(['changes' => [['who' => 'role:1', 'columns' => [['service' => 'claims', 'table' => 'claims', 'column' => 'misc', 'values' => 'held']]]]]);
        $this->fresh();
        $asked = $this->ask([['who' => null, 'columns' => ['claims.misc']]]);
        $this->nobody();
        $answer = Answers::give($asked['link']['token'], [['item' => 1, 'answer' => 'not_personal', 'why' => 'Only a colour']]);
        $this->assertSame([false, 'held'], [$answer['applied'], $this->gets('role:1', 'claims', 'misc')]);
        $this->actAs(1);
        $this->assertTrue(Answers::apply($asked['id'])['applied']);
        $this->assertSame('real', $this->gets('role:1', 'claims', 'misc'));
        $row = $this->db()->table(Tables::COLUMN)->where('column_name', 'misc')->first();
        $this->assertSame(['clear', 'Only a colour'], [$row->verdict, $row->decided_reason]);
    }

    /** A fault anywhere leaves the question open and the settings as they were. */
    public function testAllOrNothing(): void
    {
        $asked = $this->ask([self::email()]);
        $before = $this->settings();
        $this->db()->getSchemaBuilder()->drop(Tables::YES);
        try {
            Answers::give($asked['link']['token'], [['item' => 1, 'answer' => 'covered']]);
            $this->fail('It was stored without its record.');
        } catch (\Illuminate\Database\QueryException) {
        }
        $this->assertSame([$before, 'open', 'real'], [$this->settings(), Questions::row($asked['id'])->state, $this->gets('role:1', 'claims', 'email')]);
    }

    public function testWhatTheLinkShows(): void
    {
        $asked = $this->ask([self::email()]);
        $this->db()->table('service')->insert(['id' => 2, 'name' => 'payroll', 'label' => 'Payroll', 'type' => 'sqlite']);
        $this->fresh();
        $this->nobody();
        $open = Answers::open($asked['link']['token']);
        $this->assertSame(['Anna Berg', null, 'User 1', 'Production', 'Claims', 'Reminder letters', '2027-01-04', '2027-12-28'],
            [$open['for'], $open['instead_of'], $open['asked_by'], $open['server'], $open['api'], $open['what_for'], $open['answer_by'], $open['asked_again']]);
        $item = $open['items'][0];
        $this->assertSame(['Analyst', 'real', [['table' => 'claims', 'column' => 'email']]], [$item['caller'], $item['today'], $item['columns']]);
        $this->assertContains('Dashboard', $item['callers']);
        $this->assertSame('real', $item['answers'][0]['answer']);
        $this->assertSame('covered', end($item['answers'])['answer']);
        $text = json_encode($open);
        foreach (['from-a-row', 'payroll', 'Payroll', 'role:1', '"id"', 'token'] as $never) {
            $this->assertStringNotContainsString($never, $text);
        }
        $this->assertNotNull(Questions::listed([])['questions'][0]['opened_at']);
        $this->assertFalse(Answers::open('nothing'));
        $this->assertFalse(Answers::give('nothing', []));
    }
}
