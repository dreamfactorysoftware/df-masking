<?php

declare(strict_types=1);

namespace DreamFactory\Core\Masking\Tests\Unit\Platform;

use DreamFactory\Core\Exceptions\BadRequestException;
use DreamFactory\Core\Exceptions\NotFoundException;
use DreamFactory\Core\Masking\Callers\Rehearsal\LimitRun;
use DreamFactory\Core\Masking\Callers\Rehearsal\Recorded;
use DreamFactory\Core\Masking\Resources\Handlers\CallersHandler;
use DreamFactory\Core\Masking\Resources\Handlers\RehearsalHandler;
use DreamFactory\Core\Masking\Support\Tables;
use DreamFactory\Core\Masking\Tests\TestCase;
use Illuminate\Support\Facades\Schema;

/** What a planned change does to the programs that call the API. */
final class RehearsalTest extends TestCase
{
    use ActsAsCaller;
    use CallersOfAnInstance {
        setUp as private setUpInstance;
    }

    protected function setUp(): void
    {
        $this->setUpInstance();
        $this->app->instance('router', new class {
            public function getMiddlewareGroups(): array
            {
                return ['df.api' => ['df.activity_ledger']];
            }
        });
        Schema::create('agent_activity_ledger', function ($t) {
            $t->bigIncrements('id');
            foreach (['app_id', 'user_id', 'role_id', 'status_code', 'agent_id', 'personal'] as $c) {
                $t->integer($c)->nullable();
            }
            foreach (['service_name', 'table_name', 'resource', 'verb', 'query_shape', 'outcome', 'reason', 'error', 'client_ip', 'caller', 'trace_id', 'masked_fields', 'real_fields', 'refused_service', 'refused_table'] as $c) {
                $t->string($c)->nullable();
            }
            $t->integer('started_ms')->nullable();
            $t->boolean('console')->default(false);
            $t->dateTime('occurred_at');
        });
        $this->db()->table(Tables::COLUMN)->insert([
            'service_id' => 1, 'table_name' => 'claims', 'column_name' => 'service_date', 'verdict' => 'masked', 'class' => 'special_category', 'tier' => 'restricted',
            'score' => 90, 'source' => 'detected', 'db_type' => 'date', 'ordinal' => 2, 'scanned_at' => '2026-01-01 00:00:00',
        ]);
        $this->forgetMemos();
    }

    private function called(string $table, ?string $shape = null, array $more = [], int $times = 1): void
    {
        $row = $more + [
            'app_id' => 4, 'role_id' => 1, 'user_id' => null, 'status_code' => 200, 'outcome' => 'ok', 'reason' => null, 'service_name' => 'claims', 'table_name' => $table,
            'resource' => '_table/' . $table, 'verb' => 'GET', 'query_shape' => $shape, 'console' => false, 'occurred_at' => now()->subDay()->format('Y-m-d H:i:s'),
        ];
        $this->db()->table('agent_activity_ledger')->insert(array_fill(0, $times, $row));
    }

    /** @return array<string,array> by kind|id */
    private function rehearse(array $payload): array
    {
        $this->last = (new RehearsalHandler())->rehearse($payload);

        return array_combine(array_map(static fn (array $c): string => $c['kind'] . '|' . $c['id'], $this->last['callers']), $this->last['callers']);
    }

    private array $last = [];

    private static function masks(string $kind, string $id, array $more = ['values' => 'masked']): array
    {
        return ['callers' => ['changes' => [['kind' => $kind, 'id' => $id] + $more]]];
    }

    private static function codes(array $list): array
    {
        return array_combine(array_column($list, 'code'), array_map(static fn (array $s): array => [$s['kinds'], $s['calls']], $list));
    }

    public function testEveryKindOfCallIsSaidOnce(): void
    {
        $this->called('claims', 'limit=10; offset=0');
        $this->called('claims', 'limit=10; offset=10', [], 2);              // the same kind, another page
        $this->called('claims', 'fields=claim_id,amount; filter=status = ?'); // nothing personal in it
        $this->called('claims', 'fields=claim_id; filter=service_date >= ?; order=service_date desc');
        $this->called('members', 'fields=id,name; filter=email = ?');        // goes on working
        $this->called('claims', null, ['console' => true]);
        $this->called('claims', null, ['occurred_at' => now()->subDays(40)->format('Y-m-d H:i:s')]);
        $this->called('claims', null, ['status_code' => 401, 'outcome' => 'refused']);
        $stored = [$this->db()->table(Tables::ROLE_ACCESS)->get()->all(), $this->db()->table(Tables::ACTIVITY)->count()];

        $caller = $this->rehearse(self::masks('key', '4'))['key|4'];
        $this->assertSame('changes', $caller['verdict']);
        $this->assertSame(['total' => 4, 'same' => 2, 'changes' => 2, 'not_known' => 0], $caller['kinds']);
        $this->assertSame([6, ['same' => 2, 'changes' => 4, 'not_known' => 0]], [$caller['calls'], $caller['calls_by']]);
        $columns = array_column($caller['columns'], null, 'column');
        $date = $columns['service_date'];
        $this->assertSame(['date', null, 'text', '••••••••'], [$date['now']['json_type'], $date['now']['json'], $date['then']['json_type'], $date['then']['json']]);
        $this->assertSame(['kinds' => 1, 'calls' => 3], $date['read']);
        $this->assertSame(['filter' => [1, 1], 'sort' => [1, 1]], self::codes($date['stops']));
        $this->assertFalse($date['finds_exact']);
        $number = $columns['member_id'];
        $this->assertSame(['number', 'number'], [$number['now']['json_type'], $number['then']['json_type']]);
        $this->assertIsInt($number['then']['json']);
        $this->assertSame([[], true], [$columns['email']['stops'], $columns['email']['finds_exact']]);
        $this->assertSame('changes', $caller['recorded'][0]['status']);
        $this->assertSame($stored, [$this->db()->table(Tables::ROLE_ACCESS)->get()->all(), $this->db()->table(Tables::ACTIVITY)->count()]);

        $callers = array_column($this->last['callers'], 'verdict', 'id');
        $this->assertSame('unused', $callers['agent:8'], 'no call is recorded');
        $this->assertSame([['key', '5'], ['agent', 'agent:9']], array_map(static fn (array $c): array => [$c['kind'], $c['id']], array_values(array_filter($this->last['unchanged'], static fn (array $c): bool => in_array($c['id'], ['5', 'agent:9'], true)))));
    }

    public function testCallersWithTheSameRoleThatStayAreNamed(): void
    {
        $this->called('members');
        $this->called('members', null, ['app_id' => 7], 2);
        $callers = $this->rehearse(self::masks('agent', 'agent:8'));
        $this->assertSame(['agent|agent:8'], array_keys($callers));
        $stay = array_column($this->last['unchanged'], null, 'id')['4'];
        $this->assertSame(['Dashboard', 'same_role', 'real'], [$stay['name'], $stay['because'], $stay['values']]);
    }

    public function testWhatTheRecordDoesNotTellIsNotKnown(): void
    {
        $this->called('claims', null, ['outcome' => null]);                    // from before shapes were kept
        $this->called('claims', 'fields=claim_id; filter=?');
        $this->called('visits', 'fields=id; related=*');
        $this->called('visits', 'fields=id; related=claims_by_visit_id');
        $this->called('visits', 'fields=id; related=rooms_by_room_id');
        $this->called('members', 'fields=id; filter=email in ?');
        $this->called('', null, ['table_name' => null, 'resource' => '_proc/yearly(…)']);
        $caller = $this->rehearse(self::masks('key', '4'))['key|4'];
        $this->assertSame(['total' => 7, 'same' => 1, 'changes' => 1, 'not_known' => 5], $caller['kinds']);
        $this->assertEqualsCanonicalizing(['not_recorded', 'shape_incomplete', 'related', 'list_over_25', 'routine'], array_column($caller['not_known'], 'code'));

        $this->db()->table('agent_activity_ledger')->where('query_shape', 'like', '%claims_by%')->delete();
        $this->assertSame('not_known', $this->rehearse(self::masks('key', '4'))['key|4']['verdict']);
        $this->assertSame([['code' => 'not_told_apart', 'kinds' => null, 'calls' => null]], $this->rehearse(self::masks('agent_as_admin', 'admins'))['agent_as_admin|admins']['not_known']);
        Schema::drop('agent_activity_ledger');
        $this->assertSame(['not_known', null, 'no_log'], [($c = $this->rehearse(self::masks('key', '4'))['key|4'])['verdict'], $c['kinds'], $c['not_known'][0]['code']]);
    }

    public function testAnotherFormatOfAColumn(): void
    {
        $this->called('claims', 'filter=service_date is null; order=service_date');
        $this->called('claims', 'fields=claim_id');
        (new CallersHandler())->patch(['changes' => [['kind' => 'key', 'id' => '4', 'values' => 'masked']]]);
        $this->forgetMemos();
        $callers = $this->rehearse(['columns' => [['service' => 'claims', 'table' => 'claims', 'column' => 'service_date', 'format' => 'year_month']]]);
        $caller = $callers['key|4'];
        $this->assertSame(['total' => 2, 'same' => 1, 'changes' => 1, 'not_known' => 0], $caller['kinds']);
        $this->assertSame([['redact', 'text'], ['year_month', 'year_month', '2024-03']], [
            [$caller['columns'][0]['now']['format'], $caller['columns'][0]['now']['json_type']],
            [$caller['columns'][0]['then']['format'], $caller['columns'][0]['then']['json_type'], $caller['columns'][0]['then']['json']],
        ]);
        $this->assertSame([], $caller['columns'][0]['stops'], 'it was not sorted by before either');
        $this->assertArrayNotHasKey('agent|agent:9', $callers, 'gets the stored date');
        $this->assertContains('agent:9', array_column($this->last['unchanged'], 'id'));
        $this->assertNull($this->db()->table(Tables::COLUMN)->where('column_name', 'service_date')->value('mask_format'));
    }

    public function testAColumnThatIsMarkedPersonal(): void
    {
        $this->db()->table(Tables::COLUMN)->insert(['service_id' => 1, 'table_name' => 'claims', 'column_name' => 'note', 'verdict' => 'clear', 'class' => null, 'tier' => null,
            'score' => 0, 'source' => 'detected', 'db_type' => 'varchar(80)', 'ordinal' => 3]);
        (new CallersHandler())->patch(['changes' => [['kind' => 'key', 'id' => '4', 'values' => 'masked']]]);
        $this->forgetMemos();
        $this->called('claims');
        $caller = $this->rehearse(['columns' => [['service' => 'claims', 'table' => 'claims', 'column' => 'note', 'class' => 'free_text_pii']]])['key|4'];
        $this->assertSame([['note', 'real', 'masked']], array_map(static fn (array $c): array => [$c['column'], $c['now']['values'], $c['then']['values']], $caller['columns']));
        $this->assertSame('changes', $caller['verdict']);
        $this->assertSame('clear', $this->db()->table(Tables::COLUMN)->where('column_name', 'note')->value('verdict'));
    }

    public function testNewRecordsWithValuesReadBeforeAreNotKnown(): void
    {
        $this->db()->table('role_service_access')->where('role_id', 1)->update(['verb_mask' => 15]);
        $this->called('members');
        $this->called('members', 'records=1', ['verb' => 'POST']);
        $this->called('members', 'records=3', ['verb' => 'PATCH']);
        $this->called('members', 'filter=ssn = ?', ['verb' => 'PATCH']);
        $caller = $this->rehearse(self::masks('key', '4'))['key|4'];
        $this->assertSame(['total' => 4, 'same' => 1, 'changes' => 2, 'not_known' => 1], $caller['kinds']);
        $this->assertSame(['insert_values'], array_column($caller['not_known'], 'code'));
        $this->assertSame(['write_refused'], array_column(array_column($caller['columns'], null, 'column')['ssn']['stops'], 'code'));
        $this->assertContains(['service' => 'claims', 'table' => 'members', 'updates' => true, 'inserts' => true, 'by_id' => true], $caller['writes']);
    }

    public function testRecordsWithAMaskedIdAreNotFoundByIt(): void
    {
        $this->db()->table('role_service_access')->where('role_id', 1)->update(['verb_mask' => 15]);
        $this->db()->table(Tables::COLUMN)->where('table_name', 'members')->where('column_name', 'ssn')->update(['key_kind' => 'primary']);
        $this->forgetMemos();
        $writes = array_column($this->rehearse(self::masks('key', '4'))['key|4']['writes'], 'by_id', 'table');
        $this->assertSame([false, true], [$writes['members'], $writes['claims']]);
    }

    public function testACountHoldsNoRecord(): void
    {
        $this->called('claims', 'count_only=true');
        $this->called('claims', 'filter=service_date = ?; count_only=true');
        $caller = $this->rehearse(self::masks('key', '4'))['key|4'];
        $this->assertSame(['total' => 2, 'same' => 1, 'changes' => 1, 'not_known' => 0], $caller['kinds']);
        $date = array_column($caller['columns'], null, 'column')['service_date'];
        $this->assertSame([['kinds' => 0, 'calls' => 0], ['filter' => [1, 1]]], [$date['read'], self::codes($date['stops'])]);
    }

    public function testRelatedRecordsFoundByAMaskedColumnStayOut(): void
    {
        $this->called('members', 'fields=id; related=claims_by_member_id; claims_by_member_id.fields=claim_id');
        $this->called('members', 'fields=id; related=visits_by_email');
        $columns = array_column($this->rehearse(self::masks('key', '4'))['key|4']['columns'], null, 'column');
        $this->assertSame([['join' => [1, 1]], []], [self::codes($columns['member_id']['stops']), $columns['email']['stops']], 'by an address they are still found');
    }

    public function testFieldsOfRelatedRecords(): void
    {
        $this->called('visits', 'fields=id; related=claims_by_visit_id; claims_by_visit_id.fields=claim_id,amount');
        $this->called('visits', 'fields=id; related=claims_by_visit_id; claims_by_visit_id.fields=service_date; claims_by_visit_id.order=service_date desc');
        $caller = $this->rehearse(self::masks('key', '4'))['key|4'];
        $this->assertSame(['total' => 2, 'same' => 1, 'changes' => 1, 'not_known' => 0], $caller['kinds']);
        $this->assertSame(['sort' => [1, 1]], self::codes(array_column($caller['columns'], null, 'column')['service_date']['stops']));
    }

    public function testAKeyThatIsStopped(): void
    {
        $this->called('members', null, [], 3);
        $this->called('claims', null, ['app_id' => 7]);
        $callers = $this->rehearse(['stop' => [4]]);
        $this->assertSame(['total' => 1, 'same' => 0, 'changes' => 1, 'not_known' => 0], $callers['key|4']['kinds']);
        $this->assertSame(['key_stopped' => [1, 3]], self::codes($callers['key|4']['why']));
        $this->assertSame('unused', $callers['person|2:1']['verdict'], 'signs in with a role for this key');
        $this->assertArrayNotHasKey('agent|agent:8', $callers);
        $this->assertSame(['agent:8' => 'same_role'], array_column($this->last['unchanged'], 'because', 'id'));
        $this->assertSame('unused', $this->rehearse(['stop' => [5]])['key|5']['verdict']);
    }

    public function testCallsFromBeforeTheKeyWasMadeAreOfAnother(): void
    {
        Schema::table('app', fn ($t) => $t->dateTime('created_date')->nullable());
        $this->called('members', null, ['occurred_at' => now()->subDays(3)->format('Y-m-d H:i:s')], 5);
        $this->called('members', null, [], 2);
        $this->assertSame(7, $this->rehearse(['stop' => [4]])['key|4']['calls']);
        $this->db()->table('app')->where('id', 4)->update(['created_date' => now()->subDays(2)->format('Y-m-d H:i:s')]);
        $this->assertSame(2, $this->rehearse(['stop' => [4]])['key|4']['calls']);
    }

    public function testOtherTablesOfARole(): void
    {
        $this->called('members');
        $this->called('claims', null, ['resource' => '_table/claims/7'], 2);
        $this->called('visits', 'related=members_by_member_id');
        $row = static fn (string $component, array $more = []): array => $more + ['service_id' => 1, 'component' => $component, 'verb_mask' => 1, 'requestor_mask' => 1];
        $caller = $this->rehearse(['role' => ['id' => 1, 'access' => [$row('_table/visits'), $row('_table/claims'), $row('_table/claims/*')]]])['key|4'];
        $this->assertSame(['total' => 3, 'same' => 1, 'changes' => 2, 'not_known' => 0], $caller['kinds']);
        $this->assertSame([['members', 2]], array_map(static fn (array $w): array => [$w['table'], $w['kinds']], $caller['why']));
        $caller = $this->rehearse(['role' => ['id' => 1, 'access' => [$row('*')]]])['key|4'];
        $this->assertSame(['same', 3], [$caller['verdict'], $caller['kinds']['same']]);
        $caller = $this->rehearse(['role' => ['id' => 1, 'access' => [$row('*', ['filters' => [['name' => 'a', 'operator' => '=', 'value' => 1]]])]]])['key|4'];
        $this->assertSame(['not_known', 'record_filter'], [$caller['verdict'], $caller['not_known'][0]['code']]);
    }

    public function testARecordFilterOnRelatedRecordsAndDescriptions(): void
    {
        $row = static fn (string $component, array $more = []): array => $more + ['service_id' => 1, 'component' => $component, 'verb_mask' => 1, 'requestor_mask' => 1];
        $access = [$row('*'), $row('_table/members', ['filters' => [['name' => 'a', 'operator' => '=', 'value' => 1]]])];
        $this->called('visits', 'related=members_by_member_id');
        $this->called('visits', 'related=*');
        $this->called('members', null, ['resource' => '_schema/members']);
        $this->called('visits');
        $caller = $this->rehearse(['role' => ['id' => 1, 'access' => $access]])['key|4'];
        $this->assertSame(['total' => 4, 'same' => 1, 'changes' => 0, 'not_known' => 3], $caller['kinds']);
        $this->assertEqualsCanonicalizing(['record_filter', 'related', 'description'], array_column($caller['not_known'], 'code'));
        $why = $this->rehearse(['role' => ['id' => 1, 'access' => [$row('_table/*')]]])['key|4']['why'];
        $this->assertSame(['_schema/members'], array_column($why, 'table'), 'not taken for the table itself');
    }

    public function testALimitIsRunOverTheCallsOfTheLastDays(): void
    {
        $at = static fn (int $second): array => ['occurred_at' => now()->subDay()->startOfMinute()->addSeconds($second)->format('Y-m-d H:i:s')];
        $this->called('members', null, $at(0), 4);
        $this->called('members', null, ['app_id' => 7] + $at(30), 3);
        $this->called('members', null, $at(61), 2);
        $this->called('members', null, ['status_code' => 401, 'outcome' => 'refused'] + $at(62), 9);
        $limit = ['type' => 'instance.role', 'role_id' => 1, 'rate' => 5, 'period' => 'minute'];
        $callers = $this->rehearse(['limit' => $limit]);
        $counted = static fn (string $who): array => array_diff_key($callers[$who]['limit'], ['from' => 1]);
        $this->assertSame(['calls' => 6, 'over' => 0], $counted('key|4'));
        $this->assertSame(['calls' => 3, 'over' => 2], $counted('agent|agent:8'), 'one counter for the role');
        $this->assertSame(['changes', 'same'], [$callers['agent|agent:8']['verdict'], $callers['key|4']['verdict']]);
        $this->assertSame([7, 2, true], [$this->last['limit']['busiest']['calls'], $this->last['limit']['over'], $this->last['limit']['shared']]);
        $this->assertSame(0, ($this->rehearse(['limit' => ['rate' => 7, 'period' => 0] + $limit])['key|4']['limit']['over']));
    }

    public function testALimitCountsCallsThatWereNotAnswered(): void
    {
        Schema::table('app', fn ($t) => $t->dateTime('created_date')->nullable());
        $made = now()->subDay()->startOfMinute();
        $this->db()->table('app')->where('id', 4)->update(['created_date' => $made->format('Y-m-d H:i:s')]);
        $at = static fn (int $second): array => ['occurred_at' => $made->copy()->addSeconds($second)->format('Y-m-d H:i:s')];
        $this->called('members', null, $at(-7200), 50); // of another key with this number
        $this->called('members', null, ['status_code' => 404, 'outcome' => 'failed'] + $at(5), 6);
        $this->called('members', null, $at(6), 2);
        $caller = $this->rehearse(['limit' => ['type' => 'instance', 'rate' => 5, 'period' => 'minute']])['key|4'];
        $this->assertSame(2, $caller['calls']);
        $this->assertSame([8, 3], [$caller['limit']['calls'], $caller['limit']['over']]);
        $this->assertSame($caller['calls_from'], $caller['limit']['from']);
    }

    public function testALimitLooksUpAllItsCallersTogether(): void
    {
        foreach (['app', 'user'] as $table) {
            Schema::table($table, fn ($t) => $t->dateTime('created_date')->nullable());
        }
        $this->db()->table('user')->where('id', 2)->update(['created_date' => now()->subHour()->format('Y-m-d H:i:s')]);
        $at = static fn (int $hours): array => ['occurred_at' => now()->subHours($hours)->format('Y-m-d H:i:s')];
        foreach ([5, 0] as $hours) { // the first ones are from before the person was made
            $this->called('members', null, ['app_id' => null, 'user_id' => 2] + $at($hours), 2);
        }
        for ($n = 100; $n < 130; $n++) {
            $this->called('members', null, ['app_id' => $n]);
            $this->called('members', null, ['app_id' => null, 'user_id' => $n]);
        }
        $from = now()->subDays(2)->getTimestamp();
        $log = new Recorded($from, time());
        $this->db()->enableQueryLog();
        $run = new LimitRun(['type' => 'instance', 'rate' => 500, 'period' => 'minute'], $log, $from);
        $asked = array_filter($this->db()->getQueryLog(), static fn (array $q): bool => str_contains($q['query'], 'created_date'));
        $this->db()->disableQueryLog();
        $this->assertCount(2, $asked, 'once for keys and once for people');
        $this->assertSame(62, $run->wire()['calls']);
        $this->assertSame(2, $run->of(['id' => '2:1', 'app_id' => null, 'user_id' => 2])['calls']);
    }

    public function testTheColumnRelatedRecordsAreFoundByComesAlong(): void
    {
        (new CallersHandler())->patch(['changes' => [['kind' => 'key', 'id' => '4', 'values' => 'masked']]]);
        $this->forgetMemos();
        $this->called('claims', 'fields=claim_id; related=plans_by_service_date');
        $this->called('claims', 'fields=claim_id');
        $caller = $this->rehearse(['columns' => [['service' => 'claims', 'table' => 'claims', 'column' => 'service_date', 'format' => 'year_month']]])['key|4'];
        $this->assertSame(['total' => 2, 'same' => 1, 'changes' => 1, 'not_known' => 0], $caller['kinds']);
    }

    public function testACallThatFindsNothingBeforeAndAfterStaysAsItIs(): void
    {
        (new CallersHandler())->patch(['changes' => [['kind' => 'key', 'id' => '4', 'values' => 'masked']]]);
        $this->forgetMemos();
        $this->called('claims', 'filter=service_date >= ?', [], 3);
        $this->called('claims', 'filter=(service_date >= ?) and (status = ?)');
        $this->called('claims', 'filter=(service_date >= ?) or (status = ?)');
        $this->called('claims', 'filter=status = ?');
        $caller = $this->rehearse(['columns' => [['service' => 'claims', 'table' => 'claims', 'column' => 'service_date', 'format' => 'year_month']]])['key|4'];
        $this->assertSame(['total' => 4, 'same' => 2, 'changes' => 2, 'not_known' => 0], $caller['kinds']);
        $this->assertSame([], $caller['columns'][0]['stops']);
    }

    public function testAnAgentThatComesWithAKeyIsCountedWithIt(): void
    {
        Schema::create('mcp_server_config', function ($t) {
            $t->unsignedInteger('service_id');
            $t->unsignedInteger('app_id')->nullable();
            $t->boolean('allow_api_key_auth')->default(true);
            $t->boolean('require_role_access')->default(false);
            $t->text('exposed_services')->nullable();
            $t->boolean('allow_writes')->default(false);
        });
        $this->db()->table('service')->insert(['id' => 30, 'name' => 'assistant', 'label' => 'Assistant', 'type' => 'mcp']);
        $this->db()->table('mcp_server_config')->insert(['service_id' => 30, 'exposed_services' => '["claims"]']);
        $this->db()->table('role_service_access')->where('role_id', 1)->update(['verb_mask' => 15]);
        $this->called('members', null, [], 9);
        $limit = ['type' => 'instance.role', 'role_id' => 1, 'rate' => 5, 'period' => 'minute'];
        $agent = $this->rehearse(['limit' => $limit])['agent|mcp:30:key:4'];
        $this->assertSame(['not_known', 'not_told_apart'], [$agent['verdict'], $agent['not_known'][0]['code']]);
        $this->assertSame('same', $this->rehearse(['limit' => ['rate' => 50] + $limit])['agent|mcp:30:key:4']['verdict']);

        $writes = array_map(static fn (array $c): bool => $c['writes'] !== [], $this->rehearse(self::masks('key', '4')));
        $this->assertSame([true, false], [$writes['key|4'], $writes['agent|mcp:30:key:4']], 'its tools do not write');
    }

    public function testHowTheCallsEndedSince(): void
    {
        $now = ['occurred_at' => now()->subMinute()->format('Y-m-d H:i:s')];
        $this->called('members', null, $now, 3);
        $this->called('members', null, ['console' => true] + $now);
        $this->called('members');
        $this->called('ssn_vault', null, ['status_code' => 401, 'outcome' => 'refused', 'reason' => 'not_allowed'] + $now, 2);
        $answer = (new RehearsalHandler())->since(gmdate('Y-m-d\TH:i:s\Z', time() - 3600), 'key|4, agent_as_admin|admins,key|99');
        $this->assertSame([5, 3, 2, 0, 0], array_map(static fn (string $n): int => $answer['callers'][0][$n], ['calls', 'ok', 'refused', 'limited', 'failed']));
        $this->assertSame([['refused', 'not_allowed', 'ssn_vault', 2]], array_map(static fn (array $r): array => [$r['outcome'], $r['reason'], $r['table'], $r['calls']], $answer['callers'][0]['not_answered']));
        $this->assertSame([[true, 5], [false, null], [false, null]], array_map(static fn (array $c): array => [$c['known'], $c['calls']], $answer['callers']));
        $this->expectException(BadRequestException::class);
        (new RehearsalHandler())->since('yesterday or so', 'key|4');
    }

    public function testWrongRequests(): void
    {
        $column = ['service' => 'claims', 'table' => 'claims', 'column' => 'service_date'];
        foreach ([[], ['stop' => ['x']], ['limit' => ['rate' => 0, 'period' => 'minute']], ['limit' => ['type' => 'instance.role', 'rate' => 1, 'period' => 'minute']],
            ['columns' => [$column]], ['columns' => [['format' => 'number'] + $column]], ['columns' => [['class' => 'nothing'] + $column]], ['role' => ['id' => 1]], ['callers' => 'all']] as $payload) {
            try {
                (new RehearsalHandler())->rehearse($payload);
                $this->fail(json_encode($payload));
            } catch (BadRequestException) {
                $this->addToAssertionCount(1);
            }
        }
        $this->expectException(NotFoundException::class);
        (new RehearsalHandler())->rehearse(['columns' => [['column' => 'gone', 'format' => null] + $column]]);
    }

    public function testWhoCanReadAColumnWithoutARecordOfCalls(): void
    {
        Schema::drop('agent_activity_ledger');
        $this->db()->table(Tables::COLUMN)->insert([
            'service_id' => 1, 'table_name' => 'visits', 'column_name' => 'tax_no', 'verdict' => 'clear', 'class' => null, 'tier' => null,
            'score' => 0, 'source' => 'detected', 'db_type' => 'varchar(20)', 'ordinal' => 1, 'scanned_at' => '2026-01-01 00:00:00',
        ]);
        $this->forgetMemos();
        $tax = ['service' => 'claims', 'table' => 'visits', 'column' => 'tax_no', 'class' => 'tax_id'];
        $this->rehearse(['columns' => [$tax]]);
        [$column] = $this->last['can_read']['columns'];
        $this->assertSame(['claims.visits.tax_no', 'tax_id'], [$column['id'], $column['class']]);
        $who = array_column($column['callers'], null, 'id');
        $this->assertArrayHasKey('4', $who);
        $this->assertArrayNotHasKey('5', $who, 'its role does not reach the table');
        $this->assertSame(['now' => 'real', 'then' => 'real'], array_intersect_key($who['4'], ['now' => 1, 'then' => 1]));
        $this->assertSame([[], true, []], [$column['scripts'], $this->last['can_read']['scripts_known'], $this->last['can_read']['scripts_not_told']]);

        $this->rehearse(self::masks('key', '4'));
        $columns = array_column($this->last['can_read']['columns'], null, 'id');
        $who = array_column($columns['claims.members.ssn']['callers'], null, 'id');
        $this->assertSame(['real', 'masked'], [$who['4']['now'], $who['4']['then']]);
        $this->assertSame(['real', 'real'], [$who['5']['now'], $who['5']['then']]);
        $this->assertSame(['now' => ['real' => 2], 'then' => ['masked' => 1, 'real' => 1]], $columns['claims.members.ssn']['by_kind']->key);
        $this->assertArrayNotHasKey('claims.visits.tax_no', $columns);
    }

    /** Deciding for everybody that a column is not personal names who gets it as stored then. */
    public function testWhoCanReadAColumnThatIsNotPersonal(): void
    {
        $this->rehearse(self::masks('key', '4'));
        (new \DreamFactory\Core\Masking\Resources\Handlers\CallersHandler())->patch(self::masks('key', '4')['callers']);
        $this->forgetMemos();
        $this->rehearse(['columns' => [['service' => 'claims', 'table' => 'members', 'column' => 'ssn', 'class' => null]]]);
        $who = array_column($this->last['can_read']['columns'][0]['callers'], null, 'id');
        $this->assertSame(['masked', 'real'], [$who['4']['now'], $who['4']['then']]);
        $this->assertSame(['real', 'real'], [$who['5']['now'], $who['5']['then']]);

        // Reading on in the same table leaves the decision as it is.
        $place = (string)$this->db()->table(Tables::COLUMN)->where('table_name', 'members')->where('column_name', 'ssn')->get()
            ->map(static fn (object $row): string => \DreamFactory\Core\Masking\Support\CallerColumns::place((int)$row->service_id, $row->table_name, $row->column_name))[0];
        $reach = (new \DreamFactory\Core\Masking\Callers\Reach())->deciding([$place => ['verdict' => 'clear', 'class' => null]]);
        $reach->load([\DreamFactory\Core\Masking\Support\CallerColumns::place(1, 'members', 'not_there')]);
        $this->assertFalse($reach->column($place)->sensitive);
    }

    /** What is held until somebody decides is not held any more once it is not personal: the caller is named. */
    public function testWhoCanReadAColumnThatWasHeld(): void
    {
        $column = ['service' => 'claims', 'table' => 'members', 'column' => 'misc'];
        $this->db()->table(Tables::COLUMN)->insert([
            'service_id' => 1, 'table_name' => 'members', 'column_name' => 'misc', 'verdict' => 'review', 'class' => 'person_name', 'tier' => 'standard',
            'score' => 50, 'source' => 'detected', 'db_type' => 'varchar', 'ordinal' => 9, 'scanned_at' => '2026-01-01 00:00:00',
        ]);
        (new CallersHandler())->patch(['changes' => [['kind' => 'key', 'id' => '4', 'columns' => [$column + ['values' => 'held']]]]]);
        $this->forgetMemos();
        $who = function (?string $class) use ($column): array {
            $this->rehearse(['columns' => [$column + ['class' => $class]]]);
            $one = array_column($this->last['can_read']['columns'][0]['callers'], null, 'id')['4'];

            return [$one['now'], $one['then'], ...(isset($one['opens']) ? ['opens'] : [])];
        };
        $this->assertSame(['masked', 'masked', 'opens'], $who('free_text_pii'), 'the rest of the text is read then');
        $this->assertSame(['masked', 'masked'], $who('person_name'));
        $this->assertSame(['masked', 'real'], $who(null));
        $this->assertSame(['masked', 'real'], $who(null), 'asking changes nothing');
    }

    public function testWhoCanReadWithAnotherRole(): void
    {
        $row = static fn (string $component): array => ['service_id' => 1, 'component' => $component, 'verb_mask' => 1, 'requestor_mask' => 1];
        $this->rehearse(['role' => ['id' => 2, 'access' => [$row('_table/claims')]]]);
        $read = [];
        foreach ($this->last['can_read']['columns'] as $column) {
            $who = array_column($column['callers'], null, 'id')['5'];
            $read[$column['id']] = [$who['now'], $who['then']];
        }
        ksort($read);
        $this->assertSame([
            'claims.claims.member_id' => ['refused', 'real'], 'claims.claims.service_date' => ['refused', 'real'],
            'claims.members.email' => ['real', 'refused'], 'claims.members.ssn' => ['real', 'refused'],
        ], $read);
        $this->rehearse(['limit' => ['type' => 'instance.role', 'role_id' => 1, 'rate' => 5, 'period' => 'minute']]);
        $this->assertSame([], $this->last['can_read']['columns']);
    }

    public function testScriptsAreToldAlikeEverywhere(): void
    {
        Schema::create('script_config', function ($t) {
            $t->integer('service_id');
            $t->text('content')->nullable();
            $t->integer('storage_service_id')->nullable();
            $t->string('storage_path')->nullable();
        });
        $scripts = ['reads' => 'platform.api.get("claims/_table/members")', 'other' => 'platform.api.get("claims/_table/rooms")', 'calls' => 'platform.api.get("reads/all")', 'open' => 'platform.api.get("claims/_table/" + name)'];
        $id = 40;
        foreach ($scripts as $name => $code) {
            $this->db()->table('service')->insert(['id' => ++$id, 'name' => $name, 'label' => $name, 'type' => 'nodejs']);
            $this->db()->table('script_config')->insert(['service_id' => $id, 'content' => $code]);
        }
        $verdicts = [];
        foreach (array_keys($scripts) as $name) {
            $this->db()->table('agent_activity_ledger')->delete();
            $this->called('', null, ['service_name' => $name, 'table_name' => null, 'resource' => 'all']);
            $this->forgetMemos();
            $caller = $this->rehearse(self::masks('key', '4', ['columns' => [['service' => 'claims', 'table' => 'members', 'column' => 'ssn', 'values' => 'masked']]]))['key|4'];
            $verdicts[$name] = [$caller['verdict'], array_column($caller['not_known'], 'code')];
        }
        $this->assertSame(['reads' => ['not_known', ['script']], 'other' => ['same', []], 'calls' => ['not_known', ['script']], 'open' => ['not_known', ['script']]], $verdicts);
        $this->assertSame(['reads'], array_column($this->last['can_read']['columns'][0]['scripts'], 'name'));
        $this->assertSame(['open'], array_column($this->last['can_read']['scripts_not_told'], 'name'));
    }
}
