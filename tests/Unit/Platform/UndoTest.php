<?php

namespace DreamFactory\Core\Masking\Tests\Unit\Platform;

use DreamFactory\Core\Exceptions\ConflictResourceException;
use DreamFactory\Core\Exceptions\ForbiddenException;
use DreamFactory\Core\Exceptions\NotFoundException;
use DreamFactory\Core\Masking\Resources\Handlers\AccessHandler;
use DreamFactory\Core\Masking\Resources\Handlers\ActivityHandler;
use DreamFactory\Core\Masking\Resources\Handlers\CallersHandler;
use DreamFactory\Core\Masking\Resources\Handlers\ColumnHandler;
use DreamFactory\Core\Masking\Resources\Handlers\OverviewHandler;
use DreamFactory\Core\Masking\Resources\Handlers\UndoHandler;
use DreamFactory\Core\Masking\Support\Activity;
use DreamFactory\Core\Masking\Support\Sentences;
use DreamFactory\Core\Masking\Support\Tables;
use DreamFactory\Core\Masking\Support\Undo;
use DreamFactory\Core\Masking\Tests\TestCase;
use PHPUnit\Framework\Attributes\DataProvider;

/** POST activity/{id}/undo, and GET activity?undo=true. */
final class UndoTest extends TestCase
{
    use ActsAsCaller;
    use CallersOfAnInstance;

    private const SSN = ['service' => 'claims', 'table' => 'members', 'column' => 'ssn'];

    private function send(array $payload): array
    {
        $answer = (new CallersHandler())->patch($payload);
        $this->forgetMemos();

        return $answer;
    }

    private function undo(int $id): array
    {
        $answer = (new UndoHandler())->undo((string)$id);
        $this->forgetMemos();

        return $answer;
    }

    /** @return array<int,array> entries by id, newest first */
    private function entries(): array
    {
        $this->forgetMemos();

        return array_column((new ActivityHandler())->list(null, null, null, 'true')['resource'], null, 'id');
    }

    private function last(): int
    {
        return (int)$this->db()->table(Tables::ACTIVITY)->max('id');
    }

    private function refused(int $id): string
    {
        try {
            $this->undo($id);
        } catch (ConflictResourceException $e) {
            return $e->getContext()['reason'];
        }
        $this->fail('It was taken back.');
    }

    /** All that decides who gets what, without who wrote it when. */
    private function settings(): array
    {
        $drop = static fn (object $row): array => array_diff_key((array)$row, array_flip(['id', 'updated_at', 'updated_by', 'created_at', 'mask_format_at', 'evidence', 'examples', 'scan_result']));
        $columns = $this->db()->table(Tables::COLUMN)->orderBy('id')->get()->map($drop)->all();

        return [(new CallersHandler())->get()['version'], (new AccessHandler())->get()['version'], $columns, $this->db()->table(Tables::CALLER_COLUMN)->orderBy('who')->get()->map($drop)->all()];
    }

    /** @return array<string,array{0:\Closure}> */
    public static function changes(): array
    {
        $callers = static fn (array $payload): \Closure => static fn () => (new CallersHandler())->patch($payload);
        $column = static fn (array $payload, string $id = 'claims.members.ssn'): \Closure => static fn () => (new ColumnHandler())->decide($id, $payload);

        return [
            'a key as a whole' => [$callers(['changes' => [['kind' => 'key', 'id' => '4', 'values' => 'masked']]])],
            'one column of a key' => [$callers(['changes' => [['kind' => 'key', 'id' => '4', 'columns' => [self::SSN + ['values' => 'masked']]]]])],
            'a column for everybody' => [$callers(['column' => self::SSN + ['values' => 'masked']])],
            'new keys' => [$callers(['new_keys' => 'masked'])],
            'new keys and a caller' => [$callers(['new_keys' => 'masked', 'changes' => [['kind' => 'admins', 'values' => 'masked']]])],
            'not sensitive' => [$column(['class' => null, 'reason' => 'Test data'])],
            'another class' => [$column(['class' => 'phone'])],
            'a class for a column to confirm' => [$column(['class' => 'national_id'])],
            'a format' => [$column(['format' => 'redact'])],
            'a class and a format' => [$column(['class' => 'phone', 'format' => 'redact'])],
            'many columns' => [static fn () => (new ColumnHandler())->decideMany(['ids' => ['claims.members.ssn', 'claims.members.email'], 'class' => null])],
            'the mode' => [static fn () => (new OverviewHandler())->setMode(['mode' => 'on'])],
            'access of a role' => [static fn () => (new AccessHandler())->patch(['roles' => [['role_id' => 1, 'enabled' => true, 'scope' => 'all']]])],
            'access of AI' => [static fn () => (new AccessHandler())->patch(['ai' => 'same_as_admins'])],
        ];
    }

    #[DataProvider('changes')]
    public function testAChangeIsTakenBackAndForthAsAWhole(\Closure $change): void
    {
        $before = $this->settings();
        $change();
        $this->forgetMemos();
        $after = $this->settings();
        $this->assertNotEquals($before, $after);
        $entries = $this->entries();
        foreach ($entries as $entry) {
            $this->assertTrue($entry['undo']['possible'], $entry['text']);
            $this->assertCount(count($entries) - 1, $entry['undo']['with']);
        }

        // Any of its entries stands for the whole change.
        $id = array_key_first($entries);
        $answer = $this->undo($id);
        $this->assertEquals($before, $this->settings());
        $this->assertEqualsCanonicalizing(array_keys($entries), $answer['entries']);
        $this->assertNotSame([], $answer['written']);
        $this->assertSame($id, $this->entries()[$answer['written'][0]]['undoes']);
        $this->assertSame('taken_back', $this->refused($id));
        $this->assertSame('taken_back', $this->entries()[$id]['undo']['reason']);

        // Taking back is a change like any other.
        $this->undo($answer['written'][0]);
        $this->assertEquals($after, $this->settings());
    }

    public function testSomethingNewerStaysAsItIs(): void
    {
        $this->send(['changes' => [['kind' => 'key', 'id' => '4', 'values' => 'masked']]]);
        $first = $this->last();
        // Something else changed since: no matter.
        $this->send(['changes' => [['kind' => 'key', 'id' => '5', 'values' => 'masked']]]);
        $this->assertTrue($this->entries()[$first]['undo']['possible']);

        $this->send(['changes' => [['kind' => 'key', 'id' => '4', 'values' => 'real']]]);
        $now = $this->settings();
        $this->assertSame('changed_since', $this->refused($first));
        $this->assertSame([false, 'changed_since'], array_values(array_slice($this->entries()[$first]['undo'], 0, 2)));
        $this->assertSame($now, $this->settings());
    }

    public function testADecisionSomebodyElseMadeSinceStays(): void
    {
        (new ColumnHandler())->decide('claims.members.ssn', ['class' => 'phone']);
        $first = $this->last();
        (new ColumnHandler())->decide('claims.members.ssn', ['class' => null]);
        $this->assertSame('changed_since', $this->refused($first));
        $this->undo($this->last());
        $this->assertSame('phone', $this->db()->table(Tables::COLUMN)->where('column_name', 'ssn')->value('class'));
        $this->undo($first);
        $this->assertSame(['national_id', 'detected'], [
            $this->db()->table(Tables::COLUMN)->where('column_name', 'ssn')->value('class'), $this->db()->table(Tables::COLUMN)->where('column_name', 'ssn')->value('source'),
        ]);
    }

    public function testWhatNoLongerExists(): void
    {
        (new ColumnHandler())->decide('claims.members.ssn', ['class' => 'phone']);
        $column = $this->last();
        $this->send(['changes' => [['kind' => 'key', 'id' => '5', 'values' => 'masked']]]);
        $role = $this->last();
        $this->db()->table(Tables::COLUMN)->where('column_name', 'ssn')->delete();
        $this->db()->table('role')->where('id', 2)->delete();
        $this->assertSame(['gone', 'gone'], [$this->refused($column), $this->refused($role)]);
    }

    public function testRealValuesNeedTheSuperAdmin(): void
    {
        $this->send(['changes' => [['kind' => 'key', 'id' => '4', 'values' => 'masked']]]);
        $id = $this->last();
        $this->assertTrue($this->entries()[$id]['undo']['needs_super_admin']);
        $this->db()->table('user')->insert(['id' => 3, 'name' => 'Sam Second', 'email' => 'sam@example.test', 'is_sys_admin' => true]);
        $this->designateRootAdmin(1);
        $this->actAs(3);
        $version = (new CallersHandler())->get()['version'];
        try {
            $this->undo($id);
            $this->fail('Only the super admin gives real values.');
        } catch (ForbiddenException $e) {
        }
        $this->assertSame($version, (new CallersHandler())->get()['version']);

        // Masking again what was made real is for every administrator.
        $this->actAs(1);
        $this->undo($id);
        $given = $this->last();
        $this->assertFalse($this->entries()[$given]['undo']['needs_super_admin']);
        $this->actAs(3);
        $this->undo($given);
        $this->assertSame($version, (new CallersHandler())->get()['version']);
    }

    public function testEntriesThatAreNoSuchChange(): void
    {
        Activity::log('scan', 'Scan finished');
        Activity::log('access', 'Dashboard now gets masked values');
        $entries = $this->entries();
        $this->assertSame([['not_kept', false], ['not_kept', false]], array_values(array_map(static fn (array $e) => [$e['undo']['reason'], $e['undo']['possible']], $entries)));
        $this->assertSame('not_kept', $this->refused(array_key_first($entries)));
        $this->assertArrayNotHasKey('undo', (new ActivityHandler())->list(null, null)['resource'][0]);
        $this->expectException(NotFoundException::class);
        $this->undo(99);
    }

    public function testAChangeOfAKeyLinkedToAColumnComesBackWithIt(): void
    {
        $this->linkedKey();
        $this->send(['changes' => [['kind' => 'key', 'id' => '4', 'values' => 'masked']]]);
        $before = $this->settings();
        $this->assertCount(1, $before[3]);
        (new ColumnHandler())->decide('claims.claims.member_id', ['class' => null]);
        $this->forgetMemos();
        $this->assertCount(0, $this->settings()[3]);
        $this->undo($this->last());
        $this->assertEquals($before, $this->settings());
    }

    /** @return array<string,array{0:\Closure,1:\Closure}> a change, and its opposite */
    public static function toAndFro(): array
    {
        $key = static fn (string $values): \Closure => static fn () => (new CallersHandler())->patch(['changes' => [['kind' => 'key', 'id' => '4', 'values' => $values]]]);
        $column = static fn (string $values): \Closure => static fn () => (new CallersHandler())->patch(['changes' => [['kind' => 'key', 'id' => '4', 'columns' => [self::SSN + ['values' => $values]]]]]);
        $format = static fn (?string $format): \Closure => static fn () => (new ColumnHandler())->decide('claims.members.ssn', ['format' => $format]);
        $mode = static fn (string $values): \Closure => static fn () => (new CallersHandler())->patch(['new_keys' => $values]);

        return [
            'a key' => [$key('masked'), $key('real')],
            'one column of a key' => [$column('masked'), $column('real')],
            'a format' => [$format('redact'), $format(null)],
            'new keys' => [$mode('masked'), $mode('real')],
        ];
    }

    #[DataProvider('toAndFro')]
    public function testANewerChangeThatEndedAlikeStays(\Closure $change, \Closure $back): void
    {
        $ids = [];
        foreach ([$change, $back, $change] as $do) {
            $do();
            $this->forgetMemos();
            $ids[] = $this->last();
        }
        $now = $this->settings();
        $this->assertSame('changed_since', $this->refused($ids[0]));
        $this->assertSame([true, 'changed_since', 'changed_since'], [
            $this->entries()[$ids[2]]['undo']['possible'], $this->entries()[$ids[1]]['undo']['reason'], $this->entries()[$ids[0]]['undo']['reason'],
        ]);
        $this->assertEquals($now, $this->settings());

        // One after the other, the newest first, all of them can be.
        foreach (array_reverse($ids) as $id) {
            $this->assertTrue($this->entries()[$id]['undo']['possible']);
            $this->undo($id);
            $this->assertSame('taken_back', $this->refused($id));
        }
    }

    public function testNotForAiSessionsNorForAdministratorsWithARole(): void
    {
        $this->send(['changes' => [['kind' => 'key', 'id' => '4', 'values' => 'real', 'columns' => [self::SSN + ['values' => 'masked']]]]]);
        $rules = $this->last();
        (new ColumnHandler())->decide('claims.members.email', ['class' => 'phone']);
        $column = $this->last();
        $before = $this->settings();
        $as = [
            fn () => $this->actAs(1, true, 2),
            fn () => $this->actAs(2, false, 1),
            fn () => $this->actAs(null, false, 3, 6), // the key of an agent
            function (): void {
                $this->actAs(1);
                $request = \Illuminate\Http\Request::create('/api/v2/system/data_masking/activity/1/undo', 'POST');
                $request->headers->set('X-DreamFactory-Trace-Id', 'abc');
                $this->app->instance('request', $request);
                \DreamFactory\Core\Masking\Support\Caller::forget();
            },
        ];
        foreach ($as as $n => $who) {
            $who();
            foreach ([$rules, $column] as $id) {
                try {
                    $this->undo($id);
                    $this->fail("Caller $n took back a change.");
                } catch (ForbiddenException $e) {
                    $this->assertNotSame('', $e->getMessage());
                }
            }
        }
        $this->app->forgetInstance('request');
        $this->actAs(1);
        $this->assertEquals($before, $this->settings());
        $this->assertSame(['blocked'], array_values(array_unique(array_column(array_filter($this->entries(), static fn (array $e) => $e['id'] > $column), 'kind'))));
    }

    private function linkedKey(): void
    {
        $this->db()->table(Tables::COLUMN)->insert([
            'service_id' => 1, 'table_name' => 'members', 'column_name' => 'member_id', 'verdict' => 'clear', 'class' => null, 'tier' => null,
            'score' => 0, 'source' => 'detected', 'db_type' => 'int', 'ordinal' => 3, 'scanned_at' => '2026-01-01 00:00:00', 'key_kind' => 'primary',
        ]);
    }

    public function testAllOfAChangeComesBackOrNothing(): void
    {
        $this->linkedKey();
        $this->send(['changes' => [['kind' => 'key', 'id' => '4', 'values' => 'masked']]]);
        // The other way round for one column: it comes back for the super admin only.
        $this->send(['changes' => [['kind' => 'key', 'id' => '4', 'columns' => [['service' => 'claims', 'table' => 'claims', 'column' => 'member_id', 'values' => 'masked']]]]]);
        (new ColumnHandler())->decide('claims.claims.member_id', ['class' => null]);
        $this->forgetMemos();
        $id = $this->last();
        $this->db()->table(Tables::SCAN)->delete(); // masking somebody waits for a scan
        $before = $this->settings();
        try {
            $this->undo($id);
            $this->fail('It was taken back in part.');
        } catch (ConflictResourceException $e) {
            $this->assertSame(CallersHandler::SCAN_FIRST_MESSAGE, $e->getMessage());
        }
        $this->assertEquals($before, $this->settings());
        $this->assertSame($id, $this->last());
    }

    public function testKeysMaskedForALinkedColumnComeBackWithTheUndoneUndo(): void
    {
        $this->linkedKey();
        (new ColumnHandler())->decide('claims.claims.member_id', ['class' => null]);
        $this->forgetMemos();
        (new ColumnHandler())->decide('claims.claims.member_id', ['class' => 'special_category']);
        $this->forgetMemos();
        $id = $this->last();
        $this->send(['changes' => [['kind' => 'key', 'id' => '4', 'values' => 'masked']]]);
        $masked = $this->settings();
        $this->assertCount(1, $masked[3]);
        $answer = $this->undo($id);
        $this->assertCount(0, $this->settings()[3]);
        $this->undo($answer['written'][0]);
        $this->assertEquals($masked, $this->settings());
    }

    public function testWhatSomebodyElseChangedMeanwhileIsNotPartOfADecision(): void
    {
        $id = (int)$this->db()->table(Tables::COLUMN)->where('column_name', 'ssn')->value('id');
        $undo = Undo::before([$id], true);
        $this->send(['changes' => [['kind' => 'key', 'id' => '4', 'values' => 'masked']]]);
        $this->assertArrayNotHasKey('undo', $undo->after()->meta());

        $undo = Undo::before([$id], true);
        $this->actAs(3);
        (new ColumnHandler())->decide('claims.members.ssn', ['class' => 'phone']);
        $this->actAs(1);
        $this->assertArrayNotHasKey('undo', $undo->after()->meta());
    }

    public function testEntriesFarFromEachOther(): void
    {
        $this->send(['new_keys' => 'masked', 'changes' => [['kind' => 'admins', 'values' => 'masked']]]);
        $old = array_keys($this->entries());
        $this->db()->table(Tables::ACTIVITY)->insert(['id' => 90000, 'created_at' => now(), 'actor' => 'System', 'kind' => 'scan', 'text' => 'Scan finished']);
        (new ColumnHandler())->decide('claims.members.ssn', ['class' => 'phone']);
        $entries = $this->entries();
        foreach ($old as $id) {
            $this->assertSame([true, array_values(array_diff(array_reverse($old), [$id]))], [$entries[$id]['undo']['possible'], $entries[$id]['undo']['with']]);
        }
        $this->assertSame([true, []], [$entries[$this->last()]['undo']['possible'], $entries[$this->last()]['undo']['with']]);
    }

    public function testTheEntriesOfRequests(): void
    {
        $trace = static fn (): string => (string)\DreamFactory\Core\Utility\TraceId::get();
        (new ColumnHandler())->decideMany(['ids' => ['claims.members.ssn', 'claims.members.email'], 'class' => null]);
        $many = $this->last();
        $meta = json_decode((string)$this->db()->table(Tables::ACTIVITY)->where('id', $many)->value('meta'), true);
        $this->assertSame($trace(), $meta['trace']);
        $now = time();
        $write = fn (string $trace, int $actor, int $at, array $more = []): int => (int)$this->db()->table(Tables::ACTIVITY)->insertGetId([
            'created_at' => \DreamFactory\Core\Masking\Support\Time::fromTs($at), 'actor' => 'Alex Admin', 'actor_id' => $actor, 'kind' => 'access', 'text' => 'x',
            'meta' => json_encode(['undo' => ['change' => bin2hex(random_bytes(8)), 'rules' => []], 'trace' => $trace] + $more),
        ]);
        $settings = $write('one', 1, $now);
        $write('twice', 1, $now);
        $write('twice', 1, $now);
        $write('older', 1, $now - 600);
        $this->assertSame([7 => $many, 3 => $many, 1 => null, 2 => $settings, 4 => null, 5 => null, 6 => null, 8 => null, 9 => null], UndoHandler::entriesOf([
            7 => [$trace(), 1, $now, 'claims.members.ssn'], 3 => [$trace(), 1, $now, 'claims.members.email'], 1 => [$trace(), 1, $now, 'claims.claims.member_id'],
            2 => ['one', 1, $now, null], 4 => ['one', 2, $now, null], 5 => ['one', null, $now, null], 6 => ['twice', 1, $now, null],
            8 => ['older', 1, $now, null], 9 => ['none', 1, $now, null],
        ]));
        $this->assertSame([], UndoHandler::entriesOf([]));
    }

    /** One press of the interface: two requests with the same change_id. */
    private function press(\Closure ...$requests): void
    {
        $id = 'press-' . bin2hex(random_bytes(6));
        foreach ($requests as $request) {
            $this->request($id);
            $request();
            $this->forgetMemos();
        }
        $this->request(null);
    }

    private function request(?string $id): void
    {
        $this->app->instance('request', \Illuminate\Http\Request::create('/api/v2/system/data_masking' . ($id === null ? '' : '?change_id=' . $id), 'PATCH'));
    }

    /** @return list<array> actions, newest first */
    private function actions(?int $limit = null, ?int $before = null, ?string $kind = null): array
    {
        $this->forgetMemos();

        return (new ActivityHandler())->list($kind, $limit, $before, 'true', 'true')['resource'];
    }

    private function undoWhole(int $id): array
    {
        $answer = (new UndoHandler())->undo((string)$id, true);
        $this->forgetMemos();

        return $answer;
    }

    public function testOneActionIsOneRowAndIsTakenBackAtOnce(): void
    {
        $before = $this->settings();
        $this->press(
            static fn () => (new ColumnHandler())->decide('claims.members.ssn', ['class' => 'phone']),
            static fn () => (new CallersHandler())->patch(['new_keys' => 'masked', 'changes' => [['kind' => 'key', 'id' => '4', 'values' => 'masked']]]),
            static fn () => (new CallersHandler())->patch(['changes' => [['kind' => 'key', 'id' => '4', 'values' => 'real'], ['kind' => 'key', 'id' => '5', 'values' => 'masked']]]),
            static fn () => (new ColumnHandler())->decide('claims.members.ssn', ['class' => 'email', 'format' => 'redact']),
        );
        $after = $this->settings();
        $this->assertNotEquals($before, $after);

        $actions = $this->actions();
        $this->assertCount(1, $actions);
        [$action] = $actions;
        $this->assertSame([$this->last(), count($action['entries']), null, 'api'], [$action['id'], $action['count'], $action['undone'], $action['origin']]);
        $this->assertSame([true, null, 1], [$action['undo']['possible'], $action['undo']['reason'], $action['undo']['columns']]);

        $answer = $this->undoWhole($action['id']);
        $this->assertCount($action['count'], $answer['entries']);
        $this->assertEquals($before, $this->settings());
        [$undo, $undone] = $this->actions();
        $this->assertSame(['taken_back', $undo['actor']], [$undone['undo']['reason'], $undone['undone']['actor']]);
        $this->assertContains($undone['undone']['id'], array_column($undo['entries'], 'id'));
        $this->assertNotNull($undo['undoes']);
        foreach ($this->entries() as $entry) {
            $this->assertSame(in_array($entry['id'], $answer['entries'], true) ? 'taken_back' : null, $entry['undo']['reason']);
        }
        try {
            $this->undoWhole($action['id']);
            $this->fail('It was taken back twice.');
        } catch (ConflictResourceException $e) {
            $this->assertSame('taken_back', $e->getContext()['reason']);
        }

        $this->undoWhole($undo['id']);
        $this->assertEquals($after, $this->settings());
        $this->assertSame([null, null], [$this->actions()[2]['undone'], $this->actions()[0]['undone']]);
    }

    public function testTheReportTellsWhatWasTriedAndWhy(): void
    {
        $report = static function (): array {
            $activity = (new \ReflectionMethod(\DreamFactory\Core\Masking\Baselines\Report::class, 'activity'))->invoke(null, \DreamFactory\Core\Masking\Baselines\State::capture(), null);

            return [$activity['tried'], array_column($activity['entries'], null, 'id')];
        };
        $this->press(static fn () => (new ColumnHandler())->decide('claims.members.ssn', ['class' => 'phone']));
        $id = $this->last();
        $this->assertSame([0, null, false], [$report()[0], $report()[1][$id]['undone'], $report()[1][$id]['tried']]);

        (new UndoHandler())->undo((string)$id, false, " Not\nyet ");
        $back = $this->last();
        [$tried, $entries] = $report();
        $this->assertSame([1, 'Not yet', $back, true], [$tried, $entries[$id]['undone']['note'], $entries[$id]['undone']['id'], $entries[$id]['tried']]);
        $this->assertSame([$id, true], [$entries[$back]['undoes'], $entries[$back]['tried']]);
        $undone = array_column($this->actions(), null, 'id')[$id]['undone'];
        $this->assertSame(['Not yet', true], [$undone['note'], $undone['tried']]);

        // One that stood for an hour was made, not tried.
        $row = $this->db()->table(Tables::ACTIVITY)->where('id', $id);
        $row->update(['created_at' => gmdate('Y-m-d H:i:s', strtotime((string)$row->value('created_at')) - 3600)]);
        [$tried, $entries] = $report();
        $this->assertSame([0, false, false], [$tried, $entries[$id]['tried'], $entries[$back]['tried']]);
        $this->assertGreaterThanOrEqual(3600, $entries[$id]['undone']['after_seconds']);

        // Taken back twice, the change holds again.
        (new UndoHandler())->undo((string)$back);
        [, $entries] = $report();
        $this->assertNull($entries[$id]['undone']);
        $this->assertSame($this->last(), $entries[$back]['undone']['id']);
    }

    public function testTheTextOfAnActionNamesAllItsCallers(): void
    {
        $said = function (\Closure ...$requests): array {
            $this->press(...$requests);
            [$action] = $this->actions();

            return [$action['says_all'], $action['text'], $action['target'], $action['count']];
        };
        $patch = static fn (array $payload): \Closure => static fn () => (new CallersHandler())->patch($payload);
        $of = static fn (string $kind, string $id, string $values): array => ['kind' => $kind, 'id' => $id, 'columns' => [self::SSN + ['values' => $values]]];

        $this->assertSame(
            [true, 'Portal key now gets claims.members.ssn masked', 'claims.members.ssn', 1],
            $said($patch(['changes' => [$of('key', '5', 'masked')]])),
            'one caller reads as before'
        );
        $this->assertSame(
            [true, 'Dashboard, Night report and Rio Reader now get claims.members.ssn masked', 'claims.members.ssn', 3],
            $said($patch(['changes' => [$of('key', '4', 'masked')]])),
            'with those who change with the key'
        );
        [$both, $text] = $said($patch(['changes' => [$of('key', '4', 'real')]]), $patch(['changes' => [$of('key', '5', 'real')]]));
        $this->assertSame([true, 'Dashboard, Rio Reader and Portal key now get claims.members.ssn real'], [$both, $text]);
        $this->assertSame(
            [true, 'Dashboard and Rio Reader now get claims.members.ssn masked; Portal key now gets claims.members.email masked', null, 3],
            $said($patch(['changes' => [$of('key', '4', 'masked')]]), $patch(['changes' => [['kind' => 'key', 'id' => '5', 'columns' => [['column' => 'email', 'values' => 'masked'] + self::SSN]]]]))
        );
    }

    /** @param list<array> $rows text, target and meta */
    #[DataProvider('actionsInWords')]
    public function testActionsInWords(string $expected, array $rows): void
    {
        $this->assertSame($expected, Sentences::together(array_map(
            static fn (array $row): object => (object)['text' => $row[0], 'target' => $row[1] ?? null, 'meta' => isset($row[2]) ? json_encode($row[2]) : null],
            $rows
        )));
    }

    public static function actionsInWords(): array
    {
        $gets = static fn (string $name, string $what, string $verb = 'gets'): array => ["$name now $verb $what", null, ['kind' => 'key', 'values' => 'masked']];
        $decided = static fn (string $column): array => ['Marked not sensitive', "claims.members.$column"];

        return [
            'three' => ['A, B and Administrators now get masked values', [$gets('A', 'masked values'), $gets('B', 'masked values'), $gets('Administrators', 'masked values', 'get')]],
            'many' => ['A, B and 3 more now get masked values', array_map(static fn (string $n): array => $gets($n, 'masked values'), ['A', 'B', 'C', 'D', 'E'])],
            'with new keys' => ['A, B and new keys and scripts now get x.y.z masked', [$gets('A', 'x.y.z masked'), $gets('B', 'x.y.z masked'), $gets('New keys and scripts', 'x.y.z masked', 'get')]],
            'the same one twice' => ['A now gets masked values', [$gets('A', 'masked values'), $gets('A', 'masked values')]],
            'not the same' => ['A and C now get masked values; B now gets real values', [$gets('A', 'masked values'), $gets('B', 'real values'), $gets('C', 'masked values')]],
            'with something else' => ['New keys get masked values; A and B now get masked values', [['New keys get masked values'], $gets('A', 'masked values'), $gets('B', 'masked values')]],
            'too much' => ['one; two; and 3 more changes', [['one'], ['two'], ['three'], ['four'], ['five']]],
            'one column' => ['Marked not personal', [$decided('ssn')]],
            'columns' => ['Marked not personal (claims.members.ssn and claims.members.email)', [$decided('ssn'), $decided('email')]],
            'written before' => ['New keys get real values after the first scan; Marked 2 columns not personal: not sensitive', [['Masking set to Preview after the first scan'], ['Marked 2 columns not sensitive: not sensitive']]],
            'taken back before' => ['Took back: Marked not personal; Took back: New keys get real values', [['Took back: Marked not sensitive'], ['Took back: Masking set to Preview']]],
            'a sentence that only looks like it' => ['A rule now gets a name', [['A rule now gets a name']]],
        ];
    }

    public function testAnActionThatIsNoLongerAsItWas(): void
    {
        $this->press(
            static fn () => (new CallersHandler())->patch(['changes' => [['kind' => 'key', 'id' => '4', 'values' => 'masked']]]),
            static fn () => (new CallersHandler())->patch(['changes' => [['kind' => 'key', 'id' => '5', 'values' => 'masked']]]),
        );
        $first = $this->last();
        $this->send(['changes' => [['kind' => 'key', 'id' => '4', 'values' => 'real']]]);
        $between = $this->last();
        $now = $this->settings();
        $this->assertSame([false, 'changed_since'], array_slice(array_values($this->actions()[1]['undo']), 0, 2));
        try {
            $this->undoWhole($first);
            $this->fail('It was taken back in part.');
        } catch (ConflictResourceException $e) {
            $this->assertSame('changed_since', $e->getContext()['reason']);
        }
        $this->assertEquals($now, $this->settings());
        $this->undo($first);
        $this->undo($between);
        $actions = $this->actions();
        $this->assertNull(end($actions)['undone'], 'a part of it still stands');
        $this->undoWhole($first);
        $actions = $this->actions();
        $this->assertNotNull(end($actions)['undone'], 'the rest went back');
    }

    public function testWhatIsNotOfOneAction(): void
    {
        $this->press(static fn () => (new ColumnHandler())->decide('claims.members.ssn', ['class' => 'phone']));
        $this->press(static fn () => (new ColumnHandler())->decide('claims.members.email', ['class' => null]));
        Activity::log('rule', 'Added a rule');
        $this->assertSame([1, 1, 1], array_column($this->actions(), 'count'));
        $this->assertSame('not_kept', $this->actions()[0]['undo']['reason']);

        // an id that is used again much later
        $id = (int)$this->db()->table(Tables::ACTIVITY)->min('id');
        $meta = $this->db()->table(Tables::ACTIVITY)->where('id', $id)->value('meta');
        $this->db()->table(Tables::ACTIVITY)->insert(['created_at' => now()->addHour(), 'actor' => 'Alex Admin', 'actor_id' => 1, 'kind' => 'scan', 'text' => 'x', 'meta' => $meta]);
        $this->assertSame(1, $this->actions()[0]['count']);
    }

    public function testPagesOfActions(): void
    {
        foreach (range(1, 3) as $i) {
            $this->press(
                fn () => $this->send(['changes' => [['kind' => 'key', 'id' => '4', 'values' => $i % 2 ? 'masked' : 'real']]]),
                fn () => (new ColumnHandler())->decide('claims.members.ssn', ['class' => $i % 2 ? 'phone' : 'email']),
            );
        }
        $all = $this->actions();
        $this->assertCount(3, $all);
        $seen = [];
        $before = null;
        do {
            $page = (new ActivityHandler())->list(null, 1, $before, null, 'true');
            array_push($seen, ...array_column($page['resource'], 'id'));
            $before = min(array_column($page['resource'][0]['entries'], 'id'));
        } while ($page['has_more']);
        $this->assertSame(array_column($all, 'id'), $seen);
        $this->assertNotNull($page['since']);
        $this->assertArrayNotHasKey('undo', $page['resource'][0]);
        // the filter chooses the action, which comes as a whole
        $this->assertSame(array_column($all, 'count'), array_column($this->actions(null, null, 'decision'), 'count'));
        // in the middle of an action: it was on the page before
        $this->assertCount(2, $this->actions(null, $all[0]['id']));
    }
}
