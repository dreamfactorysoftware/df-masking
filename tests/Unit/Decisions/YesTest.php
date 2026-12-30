<?php

namespace DreamFactory\Core\Masking\Tests\Unit\Decisions;

use DreamFactory\Core\Masking\Decisions\Questions;
use DreamFactory\Core\Masking\Decisions\Who;
use DreamFactory\Core\Masking\Decisions\YesRecords;
use DreamFactory\Core\Masking\Drafts\Apply;
use DreamFactory\Core\Masking\Resources\Handlers\AccessHandler;
use DreamFactory\Core\Masking\Sheet\Sheet;
use DreamFactory\Core\Masking\Support\MaskingPart;
use DreamFactory\Core\Masking\Support\Tables;
use DreamFactory\Core\Masking\Tests\TestCase;
use Illuminate\Support\Facades\Cache;

/** Why somebody gets data the way they do, and until when. */
final class YesTest extends TestCase
{
    use PeopleWhoDecide;

    private static function yes(array $more = []): array
    {
        return $more + ['who' => 'role:1', 'service' => 'claims', 'kind' => 'email', 'answer' => 'real', 'why' => 'Support calls customers back'];
    }

    public function testWhySomethingIsSo(): void
    {
        $before = $this->settings();
        $yes = YesRecords::make(self::yes());
        $this->assertSame(['by' => 'User 1', 'said_on' => '2026-12-28', 'columns' => 2, 'until' => '2027-12-28'], array_diff_key($yes, ['id' => 1]));
        $this->assertSame($before, $this->settings());
        $this->assertNull(YesRecords::make(self::yes(['until' => null]))['until']);
        $this->assertSame([1, 2], [YesRecords::open()->count(), $this->db()->table(Tables::YES)->count()], 'a new one ends the old, which is kept');
        $sheet = Sheet::of(null, null);
        $this->assertSame(['Support calls customers back', 1], [$sheet['yes'][0]['why'], count($sheet['yes'])]);
    }

    public function testNotSo(): void
    {
        $this->assertSame([409, 'not_so'], array_slice($this->refused(static fn () => YesRecords::make(self::yes(['answer' => 'covered']))), 0, 2));
        $this->cover();
        $this->assertSame([409, 'not_so'], array_slice($this->refused(static fn () => YesRecords::make(self::yes())), 0, 2));
        $this->assertSame(2, YesRecords::make(self::yes(['answer' => 'covered', 'why' => null]))['columns']);
    }

    /** Where only some columns of a kind come so, it is about these. */
    public function testPartOfAKind(): void
    {
        $this->cover([['claims', 'email']]);
        $this->assertSame(1, YesRecords::make(self::yes())['columns']);
        $this->assertSame('[["members","email"]]', YesRecords::open()->value('places'));
        $this->assertSame(1, YesRecords::make(self::yes(['columns' => ['members.email']]))['columns']);
    }

    public function testSetWithAReason(): void
    {
        $this->assertSame(2, YesRecords::make(self::yes(['answer' => 'covered', 'apply' => true]))['columns']);
        $this->assertSame(['covered', 'covered', 'real'], [$this->gets('role:1', 'claims', 'email'), $this->gets('role:1', 'members', 'email'), $this->gets('role:3', 'claims', 'email')]);
        $this->assertSame('User 1', $this->db()->table(Tables::ACTIVITY)->where('kind', 'access')->orderByDesc('id')->value('actor'));
        $before = $this->settings();
        $this->notSuper();
        $this->assertSame([403, 'super_admin'], array_slice($this->refused(static fn () => YesRecords::make(self::yes(['apply' => true]))), 0, 2));
        $this->assertSame([$before, 'covered'], [$this->settings(), YesRecords::open()->value('answer')]);
        $this->assertSame(Who::BLOCKED, $this->db()->table(Tables::ACTIVITY)->where('kind', 'blocked')->value('text'), 'the attempt is on record');
        $this->actAs(1);
        YesRecords::make(self::yes(['apply' => true]));
        $this->assertSame('real', $this->gets('role:1', 'claims', 'email'));
    }

    /** A transaction that began before the lock would read the settings from before somebody else's change. */
    public function testTheLockGoesAroundTheTransaction(): void
    {
        $free = [];
        $this->db()->beforeStartingTransaction(static function () use (&$free): void {
            $free[] = Cache::lock('df-masking:access:write', 1)->get();
        });
        $yes = self::yes(['answer' => 'covered', 'apply' => true]);
        YesRecords::make($yes);
        $this->assertNotContains(true, $free);
        $this->assertNotSame([], $free);
        $this->assertSame(['a'], (new MaskingPart())->locked(static fn (): array => AccessHandler::locked(static fn (): array => ['a'])), 'within it, it is not waited for');
        $lock = Cache::lock('df-masking:access:write', 1);
        $this->assertTrue($lock->get(), 'and it is given back');
        $lock->release();
    }

    public function testChangedByHandAfterwards(): void
    {
        YesRecords::make(self::yes());
        $this->cover();
        $this->assertFalse(Questions::listed([])['yes'][0]['still_so']);
        $this->assertSame('real', YesRecords::open()->value('answer'), 'it is not rewritten');
    }

    public function testEnded(): void
    {
        $id = YesRecords::make(self::yes())['id'];
        $before = $this->settings();
        $this->assertSame(['id' => $id], YesRecords::end($id));
        $this->assertSame(['id' => $id], YesRecords::end($id));
        $this->assertSame([[], $before, 'User 1'], [Questions::listed([])['yes'], $this->settings(), $this->db()->table(Tables::YES)->value('ended_by')]);
        $this->assertSame([404, 'yes'], array_slice($this->refused(static fn () => YesRecords::end(77)), 0, 2));
    }

    public function testWhatIsWrong(): void
    {
        foreach ([
            [400, 'who', ['who' => 'new']], [404, 'role', ['who' => 'role:77']], [404, 'service', ['service' => 'x']], [400, 'kind', ['kind' => 'other']], [400, 'answer', ['answer' => 'held']],
            [400, 'answer', ['answer' => 'format:year']], [400, 'why', ['why' => null]], [400, 'why', ['why' => 5]], [400, 'until', ['until' => '2026-12-28']], [400, 'until', ['until' => '2028-12-28']],
            [400, 'apply', ['apply' => 'yes']], [400, 'columns', ['columns' => ['members.ssn']]], [409, 'no_right', ['who' => 'role:2', 'kind' => 'special_category', 'apply' => true]],
        ] as [$status, $code, $wrong]) {
            $this->assertSame([$status, $code], array_slice($this->refused(static fn () => YesRecords::make(self::yes($wrong))), 0, 2), json_encode($wrong));
        }
        $this->assertSame(0, $this->db()->table(Tables::YES)->count());
    }

    /** A draft hands over its reasons, also one without a day, and one about a role that reads nothing stops nothing. */
    public function testFromADraft(): void
    {
        $this->cover([['claims', 'email']]);
        $row = static fn (string $role, string $table, ?string $why): array => ['role' => $role, 'service' => 'claims', 'table' => $table, 'column' => 'email', 'gets' => 'real', 'why' => $why, 'until' => null];
        $after = Apply::of(['data' => [$row('r1', 'claims', 'Letters'), $row('r2', 'claims', 'Not to be read')]], ['r1' => 1, 'r2' => 2]);
        $after();
        $yes = $this->db()->table(Tables::YES)->get()->all();
        $this->assertSame(1, count($yes));
        $this->assertSame(['role:1', 'Letters', null, 'User 1', '[["claims","email"]]'], [$yes[0]->who, $yes[0]->why, $yes[0]->until, $yes[0]->by_name, $yes[0]->places]);
        $this->assertSame(0, YesRecords::add(self::yes(['who' => 'role:2', 'kind' => 'special_category'])));
    }

    public function testAiSessionsDecideNothing(): void
    {
        request()->headers->set('X-DreamFactory-Trace-Id', 'trace-1');
        \DreamFactory\Core\Masking\Support\Caller::forget();
        foreach ([static fn () => YesRecords::make(self::yes()), static fn () => YesRecords::end(1), fn () => $this->ask([self::email()])] as $do) {
            $this->assertSame([403, 'ai'], array_slice($this->refused($do), 0, 2));
        }
    }
}
