<?php

namespace DreamFactory\Core\Masking\Tests\Unit\Platform;

use DreamFactory\Core\Exceptions\BadRequestException;
use DreamFactory\Core\Exceptions\ConflictResourceException;
use DreamFactory\Core\Exceptions\ForbiddenException;
use DreamFactory\Core\Exceptions\NotFoundException;
use DreamFactory\Core\Masking\Baselines\Readers;
use DreamFactory\Core\Masking\Callers\Effects;
use DreamFactory\Core\Masking\Resources\Handlers\CallersHandler;
use DreamFactory\Core\Masking\Resources\Handlers\ColumnHandler;
use DreamFactory\Core\Masking\Support\AccessRules;
use DreamFactory\Core\Masking\Support\CallerColumns;
use DreamFactory\Core\Masking\Support\EffectiveValues;
use DreamFactory\Core\Masking\Support\PolicyVersion;
use DreamFactory\Core\Masking\Support\Settings;
use DreamFactory\Core\Masking\Support\Subject;
use DreamFactory\Core\Masking\Support\Tables;
use DreamFactory\Core\Masking\Tests\TestCase;
use Illuminate\Support\Facades\Schema;

/** Single columns a caller gets otherwise than in general: PATCH and GET callers, POST callers/preview. */
final class CallerColumnsTest extends TestCase
{
    use ActsAsCaller;
    use CallersOfAnInstance;

    private const SSN = ['service' => 'claims', 'table' => 'members', 'column' => 'ssn'];
    private const EMAIL = ['service' => 'claims', 'table' => 'members', 'column' => 'email'];

    private function send(array $payload): array
    {
        $answer = (new CallersHandler())->patch($payload);
        $this->forgetMemos();

        return $answer;
    }

    private static function change(string $id, array $more): array
    {
        return array_combine(['kind', 'id'], explode('|', $id)) + $more;
    }

    /** @return array<string,string> "members.ssn" => what the caller gets, "!" for an exception */
    private static function gets(array $state, string $id): array
    {
        $out = [];
        foreach (self::byId($state)[$id]['reads'] as $table) {
            foreach ($table['columns'] as $c) {
                $out[$table['table'] . '.' . $c['name']] = $c['gets'] . ($c['exception'] ? '!' : '');
            }
        }

        ksort($out);

        return $out;
    }

    private static function live(Subject $who, string $table, string $column, string $tier): bool
    {
        return EffectiveValues::live()->getsColumn($who, CallerColumns::place(1, $table, $column), $tier);
    }

    /** members.member_id is a key without a class, linked to claims.member_id by its name. */
    private function linkedKey(): void
    {
        $this->db()->table(Tables::COLUMN)->insert([
            'service_id' => 1, 'table_name' => 'members', 'column_name' => 'member_id', 'verdict' => 'clear', 'class' => null, 'tier' => null,
            'score' => 0, 'source' => 'detected', 'db_type' => 'int', 'ordinal' => 3, 'scanned_at' => '2026-01-01 00:00:00',
        ] + (Schema::hasColumn(Tables::COLUMN, 'key_kind') ? ['key_kind' => 'primary'] : []));
    }

    public function testOneColumnMaskedForACallerWithRealValues(): void
    {
        $answer = $this->send(['changes' => [self::change('key|4', ['columns' => [self::SSN + ['values' => 'masked']]])]]);

        $this->assertSame(['claims.member_id' => 'real', 'members.email' => 'real', 'members.ssn' => 'masked!'], self::gets($answer, 'key|4'));
        $this->assertSame('real', self::byId($answer)['key|4']['values'], 'the caller as a whole did not change');
        $this->assertSame([self::SSN + ['class' => 'national_id', 'values' => 'masked', 'for_link' => false]], self::byId($answer)['key|4']['exceptions']);
        $this->assertSame('real', self::gets($answer, 'key|5')['members.ssn']);
        $this->assertFalse(self::live(Subject::role(1), 'members', 'ssn', 'restricted'));
        $this->assertTrue(self::live(Subject::role(1), 'members', 'email', 'identity'));
        $this->assertTrue(self::live(Subject::role(2), 'members', 'ssn', 'restricted'));

        // The agent and the person of the same role are said, not hidden.
        $also = array_column($answer['also_changed'], null, 'id');
        $this->assertSame(['agent:8', '2:1'], array_keys($also));
        $this->assertSame([self::SSN + ['from' => 'real', 'to' => 'masked']], $also['2:1']['columns']);

        $log = $this->db()->table(Tables::ACTIVITY)->orderBy('id')->pluck('text')->all();
        $this->assertContains('Dashboard now gets claims.members.ssn masked', $log);
    }

    public function testACallerCanBeSentInParts(): void
    {
        $answer = $this->send(['changes' => [
            self::change('key|4', ['values' => 'masked', 'columns' => [self::SSN + ['values' => 'masked']]]),
            ['who' => 'role:2', 'values' => 'masked'],
            self::change('key|4', ['columns' => [self::EMAIL + ['values' => 'real']]]),
            ['who' => 'role:2', 'columns' => [self::EMAIL + ['values' => 'real']]],
        ]]);

        foreach (['key|4', 'key|5'] as $key) {
            $this->assertSame('masked', self::byId($answer)[$key]['values']);
            $this->assertSame('real!', self::gets($answer, $key)['members.email']);
            $this->assertStringStartsWith('masked', self::gets($answer, $key)['members.ssn']);
        }
    }

    public function testTakingItBack(): void
    {
        $before = (new CallersHandler())->get();
        $answer = $this->send(['changes' => [self::change('key|4', ['columns' => [self::SSN + ['values' => 'masked']]])]]);
        $back = $this->send(['previous' => $answer['previous']]);
        $this->assertSame($before['version'], $back['version']);
        $this->assertSame(0, $this->db()->table(Tables::CALLER_COLUMN)->count());
        $again = $this->send(['previous' => $back['previous']]);
        $this->assertSame('masked!', self::gets($again, 'key|4')['members.ssn']);

        $this->send(['new_keys' => 'masked']);
        $this->expectException(ConflictResourceException::class);
        $this->send(['previous' => $answer['previous']]);
    }

    public function testNullIsAsInGeneralAndWhatACallerGetsAnywayIsNotStored(): void
    {
        $this->send(['changes' => [self::change('key|4', ['columns' => [self::SSN + ['values' => 'masked'], self::EMAIL + ['values' => 'real']]])]]);
        $this->assertSame(['ssn'], $this->db()->table(Tables::CALLER_COLUMN)->pluck('column_name')->all());
        $this->send(['changes' => [self::change('key|4', ['columns' => [self::SSN + ['values' => null]]])]]);
        $this->assertSame(0, $this->db()->table(Tables::CALLER_COLUMN)->count());
        $this->assertTrue(self::live(Subject::role(1), 'members', 'ssn', 'restricted'));
    }

    public function testMaskedAsAWholeWithOneRealColumn(): void
    {
        $answer = $this->send(['changes' => [self::change('key|4', ['values' => 'masked', 'columns' => [self::EMAIL + ['values' => 'real']]])]]);
        $this->assertSame(['claims.member_id' => 'masked', 'members.email' => 'real!', 'members.ssn' => 'masked'], self::gets($answer, 'key|4'));
        // Its agent was not named: masked with the role, and it keeps the column the role keeps.
        $this->assertSame(['masked', 'real!'], [self::gets($answer, 'agent|agent:8')['members.ssn'], self::gets($answer, 'agent|agent:8')['members.email']]);

        // Real as a whole again: the exception says nothing more and goes.
        $answer = $this->send(['changes' => [self::change('key|4', ['values' => 'real'])]]);
        $this->assertSame('real', self::gets($answer, 'key|4')['members.email']);
        $this->assertSame(0, $this->db()->table(Tables::CALLER_COLUMN)->where('who', 'role:1')->count());
        $this->assertSame('masked', self::byId($answer)['agent|agent:8']['values'], 'as it was');
        $this->assertFalse(self::live(Subject::role(1, true), 'members', 'ssn', 'restricted'));
    }

    public function testAColumnGivenToARoleIsNotGivenToItsAgent(): void
    {
        $this->send(['changes' => [self::change('key|4', ['values' => 'masked'])]]);
        $answer = $this->send(['changes' => [self::change('key|4', ['columns' => [self::EMAIL + ['values' => 'real']]])]]);
        $this->assertSame('real!', self::gets($answer, 'key|4')['members.email']);
        $this->assertSame('masked', self::gets($answer, 'agent|agent:8')['members.email']);
        $this->assertFalse(self::live(Subject::role(1, true), 'members', 'email', 'identity'));
        $this->assertSame(['2:1'], array_column($answer['also_changed'], 'id'));
    }

    public function testAnExceptionStaysWhenTheCallerAsAWholeChanges(): void
    {
        $this->send(['changes' => [self::change('key|4', ['columns' => [self::SSN + ['values' => 'masked']]])]]);
        $masked = $this->send(['changes' => [self::change('key|4', ['values' => 'masked'])]]);
        $this->assertSame('masked', self::gets($masked, 'key|4')['members.ssn']);
        $this->assertSame([], self::byId($masked)['key|4']['exceptions']);
    }

    public function testAnAgentGetsNoMoreThanItsRole(): void
    {
        $this->send(['changes' => [self::change('key|4', ['values' => 'masked'])]]);
        try {
            $this->send(['changes' => [self::change('agent|agent:8', ['columns' => [self::EMAIL + ['values' => 'real']]])]]);
            $this->fail('the key is masked');
        } catch (BadRequestException $e) {
            $this->assertStringContainsString("can't get more than its role", $e->getMessage());
        }
        $answer = $this->send(['changes' => [
            self::change('agent|agent:8', ['columns' => [self::EMAIL + ['values' => 'real']]]),
            self::change('key|4', ['columns' => [self::EMAIL + ['values' => 'real']]]),
        ]]);
        $this->assertSame('real!', self::gets($answer, 'agent|agent:8')['members.email']);

        // A role nobody but the agent uses is set along with it.
        $this->send(['changes' => [self::change('agent|agent:9', ['values' => 'masked'])]]);
        $answer = $this->send(['changes' => [self::change('agent|agent:9', ['columns' => [self::EMAIL + ['values' => 'real']]])]]);
        $this->assertSame('real!', self::gets($answer, 'agent|agent:9')['members.email']);
        $this->assertTrue(self::live(Subject::role(3, true), 'members', 'email', 'identity'));
        $this->assertFalse(self::live(Subject::role(3, true), 'members', 'ssn', 'restricted'));
    }

    public function testAdministratorsAndAiSignedInAsOne(): void
    {
        $answer = $this->send(['changes' => [self::change('admins|admins', ['columns' => [self::SSN + ['values' => 'masked']]])]]);
        $this->assertSame('masked!', self::gets($answer, 'admins|admins')['members.ssn']);
        $this->assertSame('masked!', self::gets($answer, 'agent_as_admin|admins')['members.ssn']);
        foreach ([Subject::admin(1), Subject::admin(1, true)] as $who) {
            $this->assertFalse(self::live($who, 'members', 'ssn', 'restricted'));
            $this->assertTrue(self::live($who, 'members', 'email', 'identity'));
        }
        $this->expectException(BadRequestException::class);
        $this->send(['changes' => [self::change('agent_as_admin|admins', ['columns' => [self::SSN + ['values' => 'real']]])]]);
    }

    /** @return array<string,array{0:array}> */
    public static function waysToMaskForAdministrators(): array
    {
        return [
            'named' => [['changes' => [['kind' => 'admins', 'id' => 'admins', 'columns' => [self::SSN + ['values' => 'masked']]]]]],
            'one column for everybody' => [['column' => self::SSN + ['values' => 'masked']]],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('waysToMaskForAdministrators')]
    public function testAColumnMaskedForAdministratorsIsMaskedForThoseWithAGrantToo(array $payload): void
    {
        Settings::set('admins_mode', 'selected');
        Settings::set('mode', 'on');
        $this->db()->table('user')->insert(['id' => 3, 'name' => 'Sam Second', 'email' => 'sam@example.test', 'is_sys_admin' => true]);
        $this->db()->table(Tables::ADMIN_GRANT)->insert(['admin_id' => 1, 'expires_at' => null]);
        PolicyVersion::bump();
        $this->forgetMemos();
        $this->assertTrue(self::live(Subject::admin(1), 'members', 'ssn', 'restricted'));
        $this->assertFalse(self::live(Subject::admin(3), 'members', 'ssn', 'restricted'));

        $preview = array_column((new CallersHandler())->preview($payload)['callers'], null, 'kind')['admins'];
        $this->assertSame([['ssn', 'real', 'masked']], array_map(static fn (array $c) => [$c['column'], $c['now'], $c['then']], $preview['columns']));

        $before = Effects::capture();
        $answer = $this->send($payload);
        $this->assertFalse(self::live(Subject::admin(1), 'members', 'ssn', 'restricted'));
        $this->assertTrue(self::live(Subject::admin(1), 'members', 'email', 'identity'), 'the rest stays as granted');
        $this->assertSame('masked!', self::gets($answer, 'admins|admins')['members.ssn']);
        $this->assertContains(['admins:admins', 'real', 'masked'], array_map(static fn (array $c) => [$c['id'], $c['from'], $c['to']], Effects::changes($before)));

        $back = $this->send(['previous' => $answer['previous']]);
        $this->assertSame('masked', self::gets($back, 'admins|admins')['members.ssn']);
        $this->assertTrue(self::live(Subject::admin(1), 'members', 'ssn', 'restricted'));
        $this->assertFalse(self::live(Subject::admin(3), 'members', 'ssn', 'restricted'));
    }

    public function testOneColumnForEverybody(): void
    {
        $answer = $this->send(['column' => self::SSN + ['values' => 'masked']]);
        foreach (array_keys(self::byId($answer)) as $id) {
            $this->assertSame('masked!', self::gets($answer, $id)['members.ssn'], $id);
            $this->assertSame('real', self::gets($answer, $id)['members.email'], $id);
        }
        $this->assertSame([], $answer['also_changed']);
        $back = $this->send(['column' => self::SSN + ['values' => null]]);
        $this->assertSame('real', self::gets($back, 'key|5')['members.ssn']);
        $this->assertSame(0, $this->db()->table(Tables::CALLER_COLUMN)->count());
    }

    public function testCallersWhoCannotReadTheTableAreLeftOut(): void
    {
        $answer = $this->send(['column' => ['service' => 'claims', 'table' => 'claims', 'column' => 'member_id', 'values' => 'masked']]);
        $this->assertNotContains('role:2', $this->db()->table(Tables::CALLER_COLUMN)->pluck('who')->all());
        $this->assertSame('masked!', self::gets($answer, 'key|4')['claims.member_id']);
    }

    public function testKeysOfLinkedTablesComeAlike(): void
    {
        $this->linkedKey();
        $claims = ['service' => 'claims', 'table' => 'claims', 'column' => 'member_id'];
        $answer = $this->send(['changes' => [self::change('key|4', ['columns' => [$claims + ['values' => 'masked']]])]]);
        $this->assertSame('masked!', self::gets($answer, 'key|4')['members.member_id']);
        $exceptions = array_column(self::byId($answer)['key|4']['exceptions'], null, 'table');
        $this->assertSame([true, 'special_category'], [$exceptions['members']['for_link'], $exceptions['members']['class']]);
        $this->assertSame(
            [CallerColumns::place(1, 'members', 'member_id')],
            array_keys(EffectiveValues::live()->addedColumns(Subject::role(1)))
        );
        $entry = EffectiveValues::live()->addedColumns(Subject::role(1))[CallerColumns::place(1, 'members', 'member_id')];
        $this->assertSame(['special_category', 'number'], [$entry['class'], $entry['format']]);

        // Taken back together.
        $answer = $this->send(['changes' => [self::change('key|4', ['columns' => [$claims + ['values' => null]]])]]);
        $this->assertArrayNotHasKey('members.member_id', self::gets($answer, 'key|4'));

        // Masked as a whole: the key without a class as well, or the sensitive one real, or as it is.
        $answer = $this->send(['changes' => [self::change('key|4', ['values' => 'masked'])]]);
        $this->assertSame(['masked', 'masked!'], [self::gets($answer, 'key|4')['claims.member_id'], self::gets($answer, 'key|4')['members.member_id']]);
        $answer = $this->send(['changes' => [self::change('key|4', ['values' => 'masked', 'links' => 'real'])]]);
        $this->assertSame('real!', self::gets($answer, 'key|4')['claims.member_id']);
        $this->assertArrayNotHasKey('members.member_id', self::gets($answer, 'key|4'));
        // One table only: nothing to link.
        $answer = $this->send(['changes' => [self::change('key|5', ['values' => 'masked'])]]);
        $this->assertArrayNotHasKey('members.member_id', self::gets($answer, 'key|5'));
    }

    public function testLinkedKeysAreLeftWithKeep(): void
    {
        $this->linkedKey();
        $answer = $this->send(['links' => 'keep', 'changes' => [self::change('key|4', ['values' => 'masked'])]]);
        $this->assertArrayNotHasKey('members.member_id', self::gets($answer, 'key|4'));
        $this->assertSame(0, $this->db()->table(Tables::CALLER_COLUMN)->count());
    }

    public function testRealValuesOfAColumnNeedTheSuperAdmin(): void
    {
        $this->send(['changes' => [self::change('key|4', ['values' => 'masked'])]]);
        $this->db()->table('user')->insert(['id' => 3, 'name' => 'Sam Second', 'email' => 'sam@example.test', 'is_sys_admin' => true]);
        $this->designateRootAdmin(1);
        $this->actAs(3);
        $preview = (new CallersHandler())->preview(['changes' => [self::change('key|4', ['columns' => [self::EMAIL + ['values' => 'real']]])]]);
        $this->assertSame([true, false], [$preview['needs_super_admin'], $preview['allowed']]);
        $this->send(['changes' => [self::change('key|5', ['columns' => [self::EMAIL + ['values' => 'masked']]])]]); // masking does not
        $this->actAs(3);
        $this->expectException(ForbiddenException::class);
        $this->send(['changes' => [self::change('key|4', ['columns' => [self::EMAIL + ['values' => 'real']]])]]);
    }

    public static function invalid(): array
    {
        $ssn = self::SSN;

        return [
            'no values' => [['columns' => [$ssn]], BadRequestException::class],
            'unknown values' => [['columns' => [$ssn + ['values' => 'some']]], BadRequestException::class],
            'neither' => [[], BadRequestException::class],
            'twice' => [['columns' => [$ssn + ['values' => 'real'], $ssn + ['values' => 'masked']]], BadRequestException::class],
            'links' => [['values' => 'masked', 'links' => 'some'], BadRequestException::class],
            'no such service' => [['columns' => [['service' => 'x', 'values' => 'masked'] + $ssn]], NotFoundException::class],
            'no such column' => [['columns' => [['column' => 'x', 'values' => 'masked'] + $ssn]], NotFoundException::class],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('invalid')]
    public function testWhatIsRefused(array $change, string $exception): void
    {
        $this->expectException($exception);
        $this->send(['changes' => [self::change('key|4', $change)]]);
    }

    public function testAColumnThatIsNotPersonalCannotBeMaskedForOneCaller(): void
    {
        $this->db()->table(Tables::COLUMN)->where('column_name', 'email')->update(['verdict' => 'clear', 'class' => null]);
        $this->expectException(BadRequestException::class);
        $this->expectExceptionMessage('not marked as personal');
        $this->send(['changes' => [self::change('key|4', ['columns' => [self::EMAIL + ['values' => 'masked']]])]]);
    }

    public function testCallersOfARoleGetTheSame(): void
    {
        $this->expectException(BadRequestException::class);
        $this->send(['changes' => [
            self::change('key|4', ['columns' => [self::SSN + ['values' => 'masked']]]),
            self::change('person|2:1', ['columns' => [self::SSN + ['values' => 'real']]]),
        ]]);
    }

    public function testThePreviewStoresNothingAndSaysWhatStops(): void
    {
        $this->app->instance('router', new class {
            public function getMiddlewareGroups(): array
            {
                return ['df.api' => ['df.activity_ledger']];
            }
        });
        Schema::create('agent_activity_ledger', function ($t) {
            $t->bigIncrements('id');
            foreach (['app_id', 'user_id', 'status_code'] as $c) {
                $t->integer($c)->nullable();
            }
            foreach (['service_name', 'table_name', 'resource', 'verb', 'query_shape'] as $c) {
                $t->string($c)->nullable();
            }
            $t->boolean('console')->default(false);
            $t->dateTime('occurred_at');
        });
        $call = static fn (string $shape, array $more = []) => $more + [
            'app_id' => 4, 'user_id' => null, 'status_code' => 200, 'service_name' => 'claims', 'table_name' => 'members', 'resource' => '_table/members',
            'verb' => 'GET', 'query_shape' => $shape, 'console' => false, 'occurred_at' => now()->subDay(),
        ];
        $this->db()->table('agent_activity_ledger')->insert([
            $call('fields=email; filter=ssn = ?; order=email desc'),
            $call('filter=(email like ?) and members.ssn is null'),
            $call('fields=ssn_hash,email; filter=email = ?'),
            $call('fields=ssn', ['console' => true]),
            $call('fields=ssn', ['occurred_at' => now()->subDays(40)]),
            $call('fields=ssn', ['app_id' => 5]),
            $call('', ['table_name' => 'claims', 'resource' => '_table/claims/7']),
        ]);
        $this->db()->table(Tables::COLUMN)->where('table_name', 'claims')->update(['key_kind' => 'primary']);
        $before = (new CallersHandler())->get()['version'];

        $preview = (new CallersHandler())->preview(['changes' => [self::change('key|4', ['values' => 'masked'])]]);
        $this->assertSame([false, true, false], [$preview['stored_data_changes'], $preview['can_undo'], $preview['needs_super_admin']]);
        $this->assertSame($before, $preview['version']);
        $caller = $preview['callers'][0];
        $this->assertSame(['now' => 'real', 'then' => 'masked'], $caller['values']);
        $this->assertSame(['ssn', 'member_id', 'email'], array_column($caller['columns'], 'column'), 'strictest first');
        $columns = array_column($caller['columns'], null, 'column');
        $this->assertSame([1, 2, 0], [$columns['ssn']['calls']['read'], $columns['ssn']['calls']['filtered'], $columns['ssn']['calls']['sorted']]);
        $this->assertSame([['code' => 'filter', 'calls' => 1]], array_map(static fn (array $s) => ['code' => $s['code'], 'calls' => $s['calls']], $columns['ssn']['stops']));
        $this->assertSame([3, 2, 1, 1], [$columns['email']['calls']['read'], $columns['email']['calls']['filtered'], $columns['email']['calls']['filtered_loosely'], $columns['email']['calls']['sorted']]);
        $this->assertSame(['filter_loosely', 'sort'], array_column($columns['email']['stops'], 'code'));
        $this->assertSame([['by_id', 1]], array_map(static fn (array $s) => [$s['code'], $s['calls']], $columns['member_id']['stops']));
        $this->assertNotNull($columns['email']['example']);
        $this->assertSame(['agent:8', '2:1'], array_column($preview['also_changed'], 'id'));

        $this->forgetMemos();
        $this->assertSame($before, (new CallersHandler())->get()['version']);
        $this->assertSame(0, $this->db()->table(Tables::ACTIVITY)->count());

        // Calls of AI signed in as an administrator are not told apart in the log.
        $preview = (new CallersHandler())->preview(['changes' => [self::change('agent_as_admin|admins', ['columns' => [self::SSN + ['values' => 'masked']]])]]);
        $this->assertFalse($preview['callers'][0]['calls_known']);
        $this->assertNull($preview['callers'][0]['columns'][0]['calls']);
        $this->assertSame(['filter', 'by_id', 'sort', 'group'], array_column($preview['callers'][0]['columns'][0]['stops'], 'code'));
    }

    public function testThePreviewAsksAboutLinkedKeysOnce(): void
    {
        $this->linkedKey();
        $preview = (new CallersHandler())->preview(['changes' => [self::change('key|4', ['values' => 'masked'])]]);
        $links = $preview['callers'][0]['links'];
        $this->assertCount(1, $links);
        $this->assertSame(['masked', true], [$links[0]['then'], $links[0]['ask']]);
        $this->assertSame(['claims', 'members'], array_column($links[0]['columns'], 'table'));
    }

    public function testNobodyIsAskedAboutLinkedKeysBeforeTheMigration(): void
    {
        $this->linkedKey();
        $payload = ['changes' => [self::change('key|4', ['values' => 'masked'])]];
        $this->assertSame([true], array_column((new CallersHandler())->preview($payload)['callers'][0]['links'], 'ask'));
        Schema::drop(Tables::CALLER_COLUMN);
        $this->forgetMemos();
        $links = (new CallersHandler())->preview($payload)['callers'][0]['links'];
        $this->assertSame([['mixed', false]], array_map(static fn (array $l) => [$l['then'], $l['ask']], $links));
    }

    public function testTheMaskingOfALinkedKeyEndsWithTheLastSensitiveOne(): void
    {
        $this->linkedKey();
        $this->send(['changes' => [self::change('key|4', ['values' => 'masked'])]]);
        $this->assertSame(['member_id'], $this->db()->table(Tables::CALLER_COLUMN)->pluck('column_name')->all());
        (new ColumnHandler())->decide('claims.claims.member_id', ['class' => null]);
        $this->assertSame(0, $this->db()->table(Tables::CALLER_COLUMN)->count());
    }

    public function testAColumnSaysHowManyGetItsRealValues(): void
    {
        $gets = static fn (): array => array_map(static fn (array $g): array => array_diff_key($g, ['new_keys' => 1]), array_column((new ColumnHandler())->columns('claims', null)['resource'], 'gets', 'column'));
        $this->assertSame(['member_id' => ['real' => 6, 'total' => 6], 'email' => ['real' => 7, 'total' => 7], 'ssn' => ['real' => 7, 'total' => 7]], $gets());
        $this->send(['changes' => [self::change('key|5', ['values' => 'masked']), self::change('key|4', ['columns' => [self::SSN + ['values' => 'masked']]])]]);
        $this->assertSame(['member_id' => ['real' => 6, 'total' => 6], 'email' => ['real' => 6, 'total' => 7], 'ssn' => ['real' => 3, 'total' => 7]], $gets());
    }

    private function newKeysGet(string $column): string
    {
        return array_column((new ColumnHandler())->columns('claims', 'members')['resource'], 'gets', 'column')[$column]['new_keys'];
    }

    public function testOneColumnForNewKeysAndScripts(): void
    {
        $before = self::byId((new CallersHandler())->get());
        $preview = (new CallersHandler())->preview(['new_keys_columns' => [self::SSN + ['values' => 'masked']]]);
        $this->assertSame([['id' => 'claims.members.ssn'] + self::SSN + ['now' => 'real', 'then' => 'masked']], $preview['new_keys_columns']);
        $this->assertSame([[], []], [$preview['also_changed'], (new CallersHandler())->get()['new_keys_columns']], 'nothing is stored');
        $answer = $this->send(['new_keys_columns' => [self::SSN + ['values' => 'masked']]]);
        $this->assertSame([self::SSN + ['class' => 'national_id', 'values' => 'masked']], $answer['new_keys_columns']);
        $this->assertSame([[], 'real'], [$answer['also_changed'], $answer['new_keys']]);
        $this->assertSame(['masked', 'real'], [$this->newKeysGet('ssn'), $this->newKeysGet('email')]);
        foreach (self::byId($answer) as $id => $caller) {
            $this->assertSame($before[$id]['values'], $caller['values']);
            $this->assertSame(str_replace('!', '', self::gets(['callers' => [$before[$id]]], $id)), str_replace('!', '', self::gets($answer, $id)), "$id keeps what it gets");
        }
        $this->assertContains('New keys and scripts now get claims.members.ssn masked', $this->db()->table(Tables::ACTIVITY)->pluck('text')->all());

        // A script, a role made from now on, and its AI sessions.
        foreach ([Subject::role(null), Subject::role(9), Subject::role(9, true)] as $who) {
            $this->assertSame([false, true], [self::live($who, 'members', 'ssn', 'restricted'), self::live($who, 'members', 'email', 'identity')]);
            $this->assertSame('on', EffectiveValues::live()->modeFor($who));
        }
        foreach ([Subject::role(1), Subject::role(1, true), Subject::admin(1), Subject::admin(1, true)] as $who) {
            $this->assertTrue(self::live($who, 'members', 'ssn', 'restricted'));
        }

        $back = $this->send(['previous' => $answer['previous']]);
        $this->assertSame([[], 0], [$back['new_keys_columns'], $this->db()->table(Tables::CALLER_COLUMN)->count()]);
        $this->assertTrue(self::live(Subject::role(9), 'members', 'ssn', 'restricted'));
    }

    public function testOneColumnForEverybodyNewKeysAndScriptsIncluded(): void
    {
        $without = $this->send(['column' => self::SSN + ['values' => 'masked']]);
        $this->assertSame([[], 'real'], [$without['new_keys_columns'], $this->newKeysGet('ssn')], 'only when it is said');
        $answer = $this->send(['column' => self::SSN + ['values' => 'masked', 'new_keys' => true]]);
        $this->assertSame('masked', $this->newKeysGet('ssn'));
        foreach (array_keys(self::byId($answer)) as $id) {
            $this->assertStringStartsWith('masked', self::gets($answer, $id)['members.ssn']);
        }
        // Keys that get everything real as a whole keep the column, and so do new ones when it is taken back.
        $answer = $this->send(['column' => self::SSN + ['values' => 'real', 'new_keys' => true]]);
        $this->assertSame(['real', []], [$this->newKeysGet('ssn'), $answer['new_keys_columns']]);
        $this->assertSame(0, $this->db()->table(Tables::CALLER_COLUMN)->whereIn('who', ['new', 'role:1', 'role:2', 'role:3', 'admins'])->count());
    }

    public function testAsInGeneralIsNotWhatNewKeysGet(): void
    {
        $this->send(['new_keys_columns' => [self::SSN + ['values' => 'masked']]]);
        $this->send(['changes' => [self::change('key|4', ['columns' => [self::SSN + ['values' => 'masked']]])]]);
        $state = $this->send(['changes' => [self::change('key|4', ['columns' => [self::SSN + ['values' => null]]])]]);
        $this->assertSame('real', self::gets($state, 'key|4')['members.ssn']);
        $this->assertTrue(self::live(Subject::role(1), 'members', 'ssn', 'restricted'));
    }

    public function testAColumnOfNewKeysStaysWhenTheRestOfNewKeysChanges(): void
    {
        $this->send(['new_keys_columns' => [self::SSN + ['values' => 'masked']]]);
        $state = $this->send(['new_keys' => 'masked']);
        $this->assertSame('masked', $this->newKeysGet('ssn'));
        $this->assertSame('real', self::byId($state)['key|4']['values']);
        $this->assertStringStartsWith('real', self::gets($state, 'key|4')['members.ssn']);
        $this->send(['new_keys' => 'real']);
        $this->assertSame(['masked', 'real'], [$this->newKeysGet('ssn'), $this->newKeysGet('email')]);
        $this->send(['new_keys' => 'masked', 'new_keys_columns' => [self::SSN + ['values' => 'real']]]);
        $this->assertSame(['real', 'masked'], [$this->newKeysGet('ssn'), $this->newKeysGet('email')]);
        $this->assertTrue(self::live(Subject::role(9), 'members', 'ssn', 'restricted'));
    }

    public function testRealValuesOfAColumnForNewKeysNeedTheSuperAdmin(): void
    {
        $this->send(['new_keys' => 'masked']);
        $this->db()->table('user')->insert(['id' => 3, 'name' => 'Sam Second', 'email' => 'sam@example.test', 'is_sys_admin' => true]);
        $this->designateRootAdmin(1);
        $this->actAs(3);
        $this->send(['new_keys_columns' => [self::EMAIL + ['values' => 'masked']]]);
        $this->expectException(ForbiddenException::class);
        $this->send(['new_keys_columns' => [self::SSN + ['values' => 'real']]]);
    }

    public function testColumnsThatWaitCountForWhoeverGetsThem(): void
    {
        $this->db()->table(Tables::COLUMN)->where('column_name', 'email')->update(['verdict' => 'review']);
        $this->db()->table(Tables::COLUMN)->insert(['service_id' => 1, 'table_name' => 'claims', 'column_name' => 'ssn', 'verdict' => 'clear', 'score' => 0,
            'source' => 'detected', 'db_type' => 'varchar(40)', 'ordinal' => 2, 'scanned_at' => '2026-01-01 00:00:00']);
        $this->forgetMemos();
        $waiting = static fn (array $state, string $id): array => array_map(static fn (array $c): string => "{$c['table']}.{$c['column']} {$c['class']} {$c['why']}", self::byId($state)[$id]['waiting']);
        $state = (new CallersHandler())->get();
        $this->assertSame(['claims.ssn national_id same_name', 'members.email email scan'], $waiting($state, 'key|4'));
        $this->assertSame(['members.email email scan'], $waiting($state, 'key|5'), 'only what it can read');
        $report = array_column((new Readers())->list(null, true), 'waiting', 'name');
        foreach (['Dashboard', 'Alex Admin'] as $name) {
            $this->assertSame(['claims.claims.ssn', 'claims.members.email'], $report[$name], $name);
        }
        $this->assertEquals(['email' => true, 'ssn' => false], array_column(array_column(self::byId($state)['key|5']['reads'], 'columns', 'table')['members'], 'waits', 'name'));
        // Everything known to be personal is masked; the column nobody decided about still comes as it is.
        $state = $this->send(['changes' => [self::change('key|4', ['values' => 'masked'])]]);
        $this->assertSame(['claims.ssn national_id same_name'], $waiting($state, 'key|4'));
        $this->assertSame([], $waiting((new CallersHandler())->get('claims', 'members'), 'key|4'));
    }

    public function testColumnsToCheckAreCountedLikeTheirGroup(): void
    {
        $this->db()->table(Tables::COLUMN)->where('column_name', 'email')->update(['verdict' => 'review']);
        foreach (['visit_no' => ['unchecked' => 'key_column'], 'ward' => ['unchecked' => 'few_values'], 'floor' => []] as $name => $evidence) {
            $this->db()->table(Tables::COLUMN)->insert(['service_id' => 1, 'table_name' => 'claims', 'column_name' => $name, 'verdict' => 'clear', 'score' => 0,
                'source' => 'detected', 'evidence' => json_encode($evidence + ['total' => 0]), 'db_type' => 'varchar(40)', 'ordinal' => 9, 'scanned_at' => '2026-01-01 00:00:00']);
        }
        $this->forgetMemos();
        $group = array_sum(array_column(\DreamFactory\Core\Masking\Support\ColumnGroups::counts([1]), 'decide'));
        $admins = self::byId((new CallersHandler())->get())['admins|admins'];
        $this->assertSame([3, 3, ['email']], [$group, $admins['to_check'], array_column($admins['waiting'], 'column')]);
        $readers = array_column((new Readers())->list(null, true), null, 'name');
        $this->assertSame([3, ['claims.members.email']], [$readers['Alex Admin']['to_check'], $readers['Alex Admin']['waiting']]);
        $this->assertSame(1, self::byId((new CallersHandler())->get('claims', 'members'))['key|5']['to_check']);
    }

    public function testTheQuestionAboutNewKeysAndAiIsAskedUntilSomebodyAnswers(): void
    {
        Settings::set(Settings::FIRST_SCAN_AT, '2026-01-01T00:00:00Z');
        $answer = $this->send(['changes' => [self::change('key|5', ['values' => 'masked'])]]);
        $this->assertTrue($answer['defaults']['ask']);
        $this->assertTrue($this->send(['previous' => $answer['previous']])['defaults']['ask'], 'taking something back is no answer');
        $this->assertTrue((new CallersHandler())->preview(['new_keys' => 'masked'])['new_keys']['then'] === 'masked');
        $this->assertTrue((new CallersHandler())->get()['defaults']['ask']);
        $this->assertFalse($this->send(['defaults_answered' => true])['defaults']['ask']);
        $this->db()->table(Tables::SETTING)->where('name', Settings::DEFAULTS_ANSWERED)->delete();
        PolicyVersion::bump();
        $answer = $this->send(['new_keys' => 'masked', 'changes' => [self::change('agent_as_admin|admins', ['values' => 'masked'])]]);
        $this->assertSame([false, 'masked', 'masked'], [$answer['defaults']['ask'], $answer['defaults']['new_keys'], $answer['defaults']['agent_as_admin']]);
        $this->assertSame('real', self::byId($answer)['admins|admins']['values']);
        $this->assertSame('real', self::byId($answer)['key|4']['values'], 'everybody else keeps what they get');
    }

    /** @return list<string> */
    private function effects(array $payload): array
    {
        $before = Effects::capture();
        $this->send($payload);

        return array_map(static fn (array $c) => implode(' ', array_filter([$c['kind'], $c['id'], $c['column'], $c['from'], $c['to']])), Effects::changes($before));
    }

    public function testWhatAChangeMeansForWhom(): void
    {
        $this->assertSame([
            'caller_column key:4 claims.members.ssn real masked',
            'caller_column agent:agent:8 claims.members.ssn real masked',
            'caller_column person:2:1 claims.members.ssn real masked',
        ], $this->effects(['changes' => [self::change('key|4', ['columns' => [self::SSN + ['values' => 'masked']]])]]));
        // Everybody there is keeps what they get; only the settings behind it are others.
        $this->assertSame(['new_keys real masked'], $this->effects(['new_keys' => 'masked']));
        $this->assertSame(['new_keys masked real'], $this->effects(['new_keys' => 'real']));
        $this->assertSame(['new_keys claims.members.email real masked'], $this->effects(['new_keys_columns' => [self::EMAIL + ['values' => 'masked']]]));
        $this->assertSame(['new_keys claims.members.email masked real'], $this->effects(['new_keys_columns' => [self::EMAIL + ['values' => null]]]));
        $this->assertSame([], $this->effects(['defaults_answered' => true]));
        $this->assertSame(['caller key:5 real masked'], $this->effects(['changes' => [self::change('key|5', ['values' => 'masked'])]]));

        $before = Effects::capture();
        Settings::set('mode', 'preview');
        Settings::set('admins_mode', 'none');
        $this->assertSame([], Effects::changes($before), 'nobody gets anything else by it');
    }

    public function testAnAdministratorWithAccessOfTheirOwn(): void
    {
        $this->send(['new_keys' => 'masked', 'changes' => [self::change('admins|admins', ['values' => 'masked'])]]);
        Settings::set('admins_mode', 'selected');
        $this->forgetMemos();
        $before = Effects::capture();
        $this->db()->table(Tables::ADMIN_GRANT)->insert(['admin_id' => 1, 'expires_at' => null]);
        $this->forgetMemos();
        $changes = Effects::changes($before);
        $this->assertContains(['admin:1', 'masked', 'real'], array_map(static fn (array $c) => [$c['id'], $c['from'], $c['to']], $changes));
    }

    public function testASettingGoesWithItsRoleAndDatabase(): void
    {
        $this->send(['changes' => [
            self::change('key|4', ['columns' => [self::SSN + ['values' => 'masked']]]),
            self::change('key|5', ['columns' => [self::SSN + ['values' => 'masked']]]),
        ]]);
        CallerColumns::forgetRole(1);
        $this->assertSame(['role:2'], $this->db()->table(Tables::CALLER_COLUMN)->pluck('who')->all());
        CallerColumns::forgetService(1);
        $this->assertSame([], AccessRules::stored()->columns);
    }

    public function testNoColumnsAreReadForAnybodyElse(): void
    {
        $this->send(['changes' => [self::change('key|5', ['columns' => [self::SSN + ['values' => 'masked']]])]]);
        EffectiveValues::live()->enforces(Subject::role(1)); // settings are read once
        $this->db()->flushQueryLog();
        $this->db()->enableQueryLog();
        $this->assertFalse(EffectiveValues::live()->hasColumns(Subject::role(1)));
        $this->assertTrue(self::live(Subject::role(1), 'members', 'ssn', 'restricted'));
        $this->assertSame([], $this->db()->getQueryLog());
        $this->db()->disableQueryLog();
    }
}
