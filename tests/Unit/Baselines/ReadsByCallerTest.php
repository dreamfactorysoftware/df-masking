<?php

namespace DreamFactory\Core\Masking\Tests\Unit\Baselines;

use DreamFactory\Core\Exceptions\BadRequestException;
use DreamFactory\Core\Masking\Baselines\BaselineService;
use DreamFactory\Core\Masking\Baselines\ReadRecord;
use DreamFactory\Core\Masking\Baselines\RequestLog;
use DreamFactory\Core\Masking\Baselines\State;
use DreamFactory\Core\Masking\Callers\Reach;
use DreamFactory\Core\Masking\Resources\Handlers\CallersHandler;
use DreamFactory\Core\Masking\Support\AccessRules;
use DreamFactory\Core\Masking\Support\Tables;
use DreamFactory\Core\Masking\Tests\TestCase;
use DreamFactory\Core\Masking\Tests\Unit\Platform\ActsAsCaller;
use DreamFactory\Core\Masking\Tests\Unit\Platform\CallersOfAnInstance;
use Illuminate\Support\Facades\Schema;

/** The same calls count as reads in the preview and in the report, as the request log itself says (df-agents). */
final class ReadsByCallerTest extends TestCase
{
    use ActsAsCaller;
    use CallersOfAnInstance;

    private int $now;

    private function install(): void
    {
        if (!class_exists('DreamFactory\\Core\\Agents\\Support\\Reads')) {
            $this->markTestSkipped('df-agents is not installed.');
        }
        $this->now = time();
        $this->app->instance('router', new class {
            public function getMiddlewareGroups(): array
            {
                return ['df.api' => ['df.activity_ledger']];
            }
        });
        Schema::create(RequestLog::TABLE, function ($t) {
            $t->bigIncrements('id');
            foreach (['app_id', 'user_id', 'status_code'] as $name) {
                $t->integer($name)->nullable();
            }
            foreach (['service_name', 'table_name', 'resource', 'verb', 'query_shape', 'outcome', 'reason', 'error', 'client_ip', 'masked_fields', 'real_fields', 'refused_service', 'refused_table'] as $name) {
                $t->string($name)->nullable();
            }
            $t->unsignedTinyInteger('personal')->nullable();
            $t->boolean('console')->default(false);
            $t->unsignedBigInteger('started_ms')->nullable();
            $t->dateTime('occurred_at');
        });
        foreach (['app', 'user'] as $table) {
            Schema::table($table, fn ($t) => $t->dateTime('created_date')->nullable());
        }
    }

    private function call(array $real, array $masked = [], array $more = []): void
    {
        $table = $more['table_name'] ?? 'members';
        $this->db()->table(RequestLog::TABLE)->insert($more + [
            'app_id' => 4, 'user_id' => null, 'status_code' => 200, 'outcome' => 'ok', 'service_name' => 'claims', 'table_name' => $table, 'resource' => "_table/$table", 'verb' => 'GET',
            'query_shape' => null, 'reason' => null, 'console' => false, 'occurred_at' => gmdate('Y-m-d H:i:s', $this->now - 3600),
            'masked_fields' => json_encode($masked), 'real_fields' => json_encode($real), 'personal' => ($masked === [] ? 0 : 1) + ($real === [] ? 0 : 2),
        ]);
    }

    private const NOT_NOTED = ['personal' => null, 'masked_fields' => null, 'real_fields' => null];

    private function calls(): void
    {
        $this->call(['ssn', 'email']);
        $this->call(['email'], ['ssn']);
        $this->call(['members_by_member_id.ssn'], [], ['table_name' => 'claims']);
        $this->call(['ssn'], [], ['verb' => 'POST', 'occurred_at' => gmdate('Y-m-d H:i:s', $this->now - 60)]);
        $this->call(['ssn'], [], ['user_id' => 1]); // an administrator with the key
        $this->call(['ssn'], [], ['app_id' => null, 'user_id' => 1]);
        $this->call(['ssn'], [], ['app_id' => null, 'user_id' => 2]);
        $this->call(['ssn'], [], ['app_id' => 5]);
        $this->call(['ssn'], [], ['app_id' => 77, 'service_name' => 'gone_api']);
        // None of these is a read of ssn: nothing answered, a test, refused, too long ago, not noted.
        $this->call([]);
        $this->call(['ssn'], [], ['console' => true]);
        $this->call(['ssn'], [], ['app_id' => 8]);
        $this->call([], [], self::NOT_NOTED + ['status_code' => 403, 'outcome' => 'refused']);
        $this->call(['ssn'], [], ['occurred_at' => gmdate('Y-m-d H:i:s', $this->now - 40 * 86400)]);
        $this->call([], [], self::NOT_NOTED);
        $this->call([], [], self::NOT_NOTED + ['app_id' => null, 'user_id' => 2]);
    }

    /** How many calls system/request_log lists for a filter given with a number. */
    private function listed(array $filter): int
    {
        $method = new \ReflectionMethod('DreamFactory\\Core\\Agents\\Support\\RequestLogReport', 'filtered');
        foreach (['since', 'until'] as $name) {
            $filter[$name] = \Illuminate\Support\Carbon::parse($filter[$name], 'UTC');
        }
        $query = $method->invoke(null, $filter);
        $reads = 'DreamFactory\\Core\\Agents\\Support\\Reads';
        $this->assertSame(['ok', false], [$filter['outcome'], $filter['console']]);
        $reads::counted($query);
        if (!isset($filter['column']) && isset($filter['personal']) && $filter['personal'] !== $reads::NOT_KNOWN) {
            $reads::ofKind($query, $filter['personal']);
        }

        return $query->count();
    }

    public function testThePreviewCountsWhatAnswersHeld(): void
    {
        $this->install();
        $this->calls();
        $preview = (new CallersHandler())->preview(['changes' => [['kind' => 'key', 'id' => '4', 'values' => 'masked']]]);
        $columns = array_column($preview['callers'][0]['columns'], 'calls', 'column');
        $ssn = $columns['ssn'];
        $this->assertSame([4, 3, 1, 1], [$ssn['read'], $ssn['read_real'], $ssn['read_masked'], $ssn['not_known']]);
        $this->assertSame(gmdate('Y-m-d\TH:i:s\Z', $this->now - 60), $ssn['last_read_at']);
        $this->assertSame(['service' => 'claims', 'table' => 'members', 'column' => 'ssn', 'app_id' => 4, 'admins' => false, 'outcome' => 'ok', 'console' => false],
            array_diff_key($ssn['filter'], ['since' => 1, 'until' => 1]));
        foreach ($columns as $calls) {
            $this->assertSame($calls['read'], $this->listed($calls['filter']));
            $this->assertSame($calls['not_known'], $this->listed($calls['not_known_filter']));
        }
        $this->assertSame(['calls', 'refused', 'fields'], array_keys($preview['calls_since']));
        $this->assertSame(gmdate('Y-m-d\TH:i:s\Z', $this->now - 3600), $preview['calls_since']['fields']);

        // Those who change with the key have theirs, too.
        $also = array_column($preview['also_changed'], null, 'id');
        $person = array_column($also['2:1']['detail']['columns'], 'calls', 'column')['ssn'];
        $this->assertSame([1, 1], [$person['read'], $person['not_known']]);
        $this->assertSame(1, $this->listed($person['filter']));
        $this->assertSame(['now' => 'real', 'then' => 'masked'], $also['2:1']['detail']['values']);
        $this->assertTrue($also['agent:8']['detail']['calls_known']);
    }

    public function testTheReadersOfAFindingWithTheirCalls(): void
    {
        $this->install();
        $this->calls();
        $found = BaselineService::readers('hipaa', 'masking.mode');
        $this->assertSame(['masking.mode', 'fail', 'real'], [$found['control'], $found['status'], $found['new_keys']]);
        $readers = [];
        foreach ($found['readers'] as $reader) {
            $readers[$reader['kind'] . '|' . $reader['id']] = [$reader['reads'], $reader['not_known']];
            foreach ($reader['tables'] as $table) {
                foreach (['filter' => 'reads', 'not_known_filter' => 'not_known'] as $filter => $number) {
                    $this->assertSame((int)$table[$number], $table[$filter] === null ? 0 : $this->listed($table[$filter]), "$number of {$reader['name']}");
                }
            }
        }
        $this->assertEquals([
            'key|4' => [4, 1], 'admins|admins' => [2, 0], 'person|2:1' => [1, 1], 'key|5' => [1, 0], 'agent|agent:8' => [0, 0], 'agent|agent:9' => [0, 0],
            'agent_as_admin|admins' => [null, null],
        ], $readers);
        $this->assertSame('key|4', array_key_first($readers), 'the one that reads the most first');
        $this->assertSame('agent_as_admin|admins', array_key_last($readers));
        $dashboard = $found['readers'][0];
        $this->assertSame(['Dashboard', 'Analyst', ['Rio Reader'], 'real'], [$dashboard['name'], $dashboard['role'], $dashboard['people'], $dashboard['values']]);
        $this->assertSame([['name' => 'ssn', 'class' => 'national_id', 'reason' => false], ['name' => 'email', 'class' => 'email', 'reason' => false]], array_column($dashboard['tables'], 'columns', 'table')['members']);
        $this->assertSame(['calls', 'refused', 'fields'], array_keys($found['calls_since']));

        $ids = static fn (string $control): array => array_map(static fn (array $r) => $r['kind'] . '|' . $r['id'], BaselineService::readers('hipaa', $control)['readers']);
        $this->assertEqualsCanonicalizing(['agent|agent:8', 'agent|agent:9', 'agent_as_admin|admins'], $ids('access.ai'));
        $this->assertEqualsCanonicalizing(['key|4', 'key|5', 'agent|agent:8', 'agent|agent:9', 'person|2:1'], $ids('access.roles_restricted'));
    }

    /** `still_open` is what the check says after the change it speaks of. */
    public function testWhatStaysOpenOnceAllOfThemAreMasked(): void
    {
        $this->install();
        foreach ([false, true] as $second) {
            if ($second) { // a database no scan has read
                $this->db()->table('service')->insert(['id' => 2, 'name' => 'hr', 'label' => 'People', 'type' => 'mysql']);
                $this->db()->table(Tables::COLUMN)->insert(['service_id' => 2, 'table_name' => 'staff', 'column_name' => 'id', 'verdict' => 'clear', 'source' => 'detected', 'score' => 0]);
                $this->forgetMemos();
            }
            $found = BaselineService::readers('hipaa', 'masking.mode');
            $answer = (new CallersHandler())->patch([
                'changes' => array_map(static fn (array $r) => ['kind' => $r['kind'], 'id' => $r['id'], 'values' => 'masked'], $found['readers']), 'new_keys' => 'masked', 'version' => $found['version'],
            ]);
            $this->forgetMemos();
            $after = array_column(BaselineService::detail('hipaa')['controls'], null, 'id')['masking.mode'];
            $this->assertSame([], BaselineService::readers('hipaa', 'masking.mode')['readers']);
            if ($second) {
                $this->assertSame(['fail', 'partly_scanned'], [$after['status'], $after['code']]);
                $this->assertSame([$after['code'], $after['detail'], $after['params']], [$found['still_open']['code'], $found['still_open']['detail'], $found['still_open']['params']]);
            } else {
                $this->assertSame('pass', $after['status']);
                $this->assertNull($found['still_open']);
            }
            (new CallersHandler())->patch($answer['previous']);
            $this->forgetMemos();
        }
    }

    /** The check after a change is worked out from what the change leaves, with nothing assumed. */
    public function testWhatExactlyOneChangeLeavesOpen(): void
    {
        $this->install();
        $this->db()->table('role')->insert(['id' => 4, 'name' => 'Billing']);
        $this->db()->table(Tables::ROLE_ACCESS)->insert(['role_id' => 4, 'enabled' => true, 'scope' => 'all', 'updated_at' => gmdate('Y-m-d H:i:s')]);
        $this->forgetMemos();
        $masked = static fn (array $readers): array => array_map(static fn (array $r): array => ['kind' => $r['kind'], 'id' => $r['id'], 'values' => 'masked'], $readers);
        foreach (['masking.mode', 'access.ai', 'access.roles_restricted', 'access.admins_all'] as $control) {
            $readers = BaselineService::readers('hipaa', $control)['readers'];
            foreach ([['changes' => $masked($readers), 'new_keys' => 'masked'], ['changes' => $masked($readers)], ['changes' => array_slice($masked($readers), 0, 1)], ['new_keys' => 'masked']] as $i => $change) {
                if (array_filter($change) === []) {
                    continue;
                }
                $version = (new CallersHandler())->get()['version'];
                $found = BaselineService::readers('hipaa', $control, $change)['still_open'];
                if ($i === 0) {
                    $this->assertSame($found, BaselineService::readers('hipaa', $control)['still_open']);
                }
                $this->assertSame($version, (new CallersHandler())->get()['version'], 'nothing is stored');
                $answer = (new CallersHandler())->patch($change);
                $this->forgetMemos();
                $now = State::capture();
                $same = $now->withRules(AccessRules::stored(), new Reach());
                $this->assertSame([$now->real, $now->keys, $now->realColumns, $now->realReaders], [$same->real, $same->keys, $same->realColumns, $same->realReaders], 'as it is read from the settings');
                $after = array_column(BaselineService::detail('hipaa')['controls'], null, 'id')[$control];
                $this->assertSame($after['status'] === 'fail' ? array_intersect_key($after, array_flip(['code', 'detail', 'params', 'open_title', 'fix'])) : null, $found, "$control $i");
                (new CallersHandler())->patch($answer['previous']);
                $this->forgetMemos();
            }
        }
    }

    public function testATestIsNotTheLastUse(): void
    {
        $this->install();
        $this->call(['ssn'], [], ['occurred_at' => gmdate('Y-m-d H:i:s', $this->now - 7200)]);
        $this->call(['ssn'], [], ['console' => true, 'occurred_at' => gmdate('Y-m-d H:i:s', $this->now - 60)]);
        $key = self::byId((new CallersHandler())->get())['key|4'];
        $iso = fn (int $ago): string => gmdate('Y-m-d\TH:i:s\Z', $this->now - $ago);
        $this->assertSame([$iso(7200), $iso(60)], [$key['last_read_at'], $key['last_test_at']]);
        $this->assertNull(self::byId((new CallersHandler())->get())['key|5']['last_test_at']);
    }

    public function testReadersNeedACheckThatIsAboutThem(): void
    {
        foreach (['', 'masking.review', 'platform.https', 'nope'] as $control) {
            try {
                BaselineService::readers('hipaa', $control);
                $this->fail($control);
            } catch (BadRequestException $e) {
                $this->assertStringContainsString('masking.mode', $e->getMessage());
            }
        }
    }

    public function testReadersWithoutARequestLog(): void
    {
        $found = BaselineService::readers('hipaa', 'masking.mode');
        $this->assertNotSame([], $found['readers']);
        $this->assertSame([null], array_values(array_unique(array_column($found['readers'], 'reads'))));
        $this->assertSame(['calls' => null, 'refused' => null, 'fields' => null], $found['calls_since']);
    }

    public function testTheRecordOfReads(): void
    {
        $this->install();
        $this->calls();
        $r = ReadRecord::capture($this->now);
        $this->assertSame([9, 9, 1, 2], [$r['counted']['reads'], $r['counted']['real'], $r['counted']['masked'], $r['counted']['not_known']]);
        $this->assertSame(9, $this->listed($r['counted']['filter']));
        $rows = array_map(static fn (array $row) => [$row['kind'], $row['name'], $row['service'], $row['table'], $row['reads'], $row['not_known'], $row['gone']], $r['by_caller']);
        $this->assertEqualsCanonicalizing([
            ['key', 'Dashboard', 'claims', 'members', 3, 1, false],
            ['admin', 'Alex Admin', 'claims', 'members', 2, 0, false],
            ['key', 'Dashboard', 'claims', 'claims', 1, 0, false],
            ['key', 'Portal key', 'claims', 'members', 1, 0, false],
            ['key', null, 'gone_api', 'members', 1, 0, true],
            ['person', 'Rio Reader', 'claims', 'members', 1, 1, false],
        ], $rows);
        $this->assertSame($r['counted']['reads'], array_sum(array_column($r['by_caller'], 'reads')), 'every call in one row');
        foreach ($r['by_caller'] as $row) {
            $this->assertSame($row['reads'], $this->listed($row['filter']), json_encode($row));
            if ($row['not_known'] > 0) {
                $this->assertSame($row['not_known'], $this->listed($row['not_known_filter']));
            }
        }
        $this->assertSame([2, 0], [ReadRecord::capture($this->now, 'gone_api')['counted']['reads'] + 1, ReadRecord::capture($this->now, 'gone_api')['by_caller_more']]);
    }

    public function testWithoutTheLogsOwnCount(): void
    {
        $this->install();
        Schema::table(RequestLog::TABLE, fn ($t) => $t->dropColumn('masked_fields'));
        $r = ReadRecord::capture($this->now);
        $this->assertSame([null, null], [$r['counted'], $r['by_caller']]);
        $preview = (new CallersHandler())->preview(['changes' => [['kind' => 'key', 'id' => '4', 'values' => 'masked']]]);
        $this->assertSame([0, null, null], array_values(array_intersect_key($preview['callers'][0]['columns'][0]['calls'], ['read' => 1, 'filter' => 1, 'read_real' => 1])));
    }

    public function testCallsFromBeforeTheKeyWasMadeAreOfAnother(): void
    {
        $this->install();
        $this->call(['ssn']);
        $ssn = fn (): array => array_column((new CallersHandler())->preview(['changes' => [['kind' => 'key', 'id' => '4', 'values' => 'masked']]])['callers'][0]['columns'], 'calls', 'column')['ssn'];
        $this->assertSame(1, $ssn()['read']);
        $this->db()->table('app')->where('id', 4)->update(['created_date' => gmdate('Y-m-d H:i:s', $this->now - 600)]);
        $this->assertSame(0, $ssn()['read']);
        $this->assertSame(0, $this->listed($ssn()['filter']));
    }

    /** Numbers of a key and of a person that belonged to others until ten minutes ago. */
    private function givenAgain(): void
    {
        $this->install();
        foreach (['app' => 4, 'user' => 2] as $table => $id) {
            $this->db()->table($table)->where('id', $id)->update(['created_date' => gmdate('Y-m-d H:i:s', $this->now - 600)]);
        }
    }

    private const AFTER = 300;

    private function at(int $ago): array
    {
        return ['occurred_at' => gmdate('Y-m-d H:i:s', $this->now - $ago)];
    }

    /** @return array<string,array> rows of the record by kind, number and whether it is deleted */
    private function record(): array
    {
        $record = ReadRecord::capture($this->now);
        $rows = [];
        foreach ($record['by_caller'] as $row) {
            $this->assertSame($row['reads'], $row['filter'] === null ? 0 : $this->listed($row['filter']), json_encode($row));
            $this->assertSame($row['not_known'], $row['not_known_filter'] === null ? 0 : $this->listed($row['not_known_filter']), json_encode($row));
            $rows["{$row['kind']}|{$row['id']}|" . ($row['deleted'] ? 'deleted' : 'there')] = [$row['name'], $row['reads'], $row['real'], $row['not_known']];
        }
        $this->assertSame($record['counted']['reads'], array_sum(array_column($record['by_caller'], 'reads')));

        return $rows;
    }

    public function testReadsOfADeletedKeyStayItsOwnWhenItsNumberIsGivenAgain(): void
    {
        $this->givenAgain();
        $this->call(['ssn']);
        $this->call(['ssn'], [], $this->at(601));
        $this->call([], [], self::NOT_NOTED);
        $this->assertSame(['key|4|deleted' => [null, 2, 2, 1]], $this->record(), 'the new key has read nothing');
        $this->call([], ['ssn'], $this->at(600));
        $this->call([], ['ssn'], $this->at(self::AFTER));
        $this->call([], [], self::NOT_NOTED + $this->at(self::AFTER));
        $this->call(['ssn'], [], ['app_id' => 5]);
        $this->assertEquals([
            'key|4|deleted' => [null, 2, 2, 1],
            'key|4|there' => ['Dashboard', 2, 0, 1],
            'key|5|there' => ['Portal key', 1, 1, 0],
        ], $this->record());
        $last = array_column(array_filter(ReadRecord::capture($this->now)['by_caller'], static fn (array $row): bool => $row['id'] === 4), 'last_at', 'deleted');
        $this->assertSame(gmdate('Y-m-d\TH:i:s\Z', $this->now - 601), $last[1]);
        $this->assertSame(gmdate('Y-m-d\TH:i:s\Z', $this->now - self::AFTER), $last[0]);
    }

    public function testReadsOfADeletedPersonAreNotOfTheNextOne(): void
    {
        $this->givenAgain();
        $person = ['app_id' => null, 'user_id' => 2];
        $this->call(['ssn'], [], $person);
        $this->call(['ssn'], [], $person + $this->at(self::AFTER));
        $this->assertEquals(['person|2|deleted' => [null, 1, 1, 0], 'person|2|there' => ['Rio Reader', 1, 1, 0]], $this->record());
        // the one before was no administrator, whatever the next one is
        $this->db()->table('user')->where('id', 2)->update(['is_sys_admin' => true]);
        $this->assertEquals(['person|2|deleted' => [null, 1, 1, 0], 'admin|2|there' => ['Rio Reader', 1, 1, 0]], $this->record());
    }

    public function testAKeyOfAnAgentWithTheNumberOfADeletedKey(): void
    {
        $this->givenAgain();
        $this->db()->table('app')->where('id', 6)->update(['created_date' => gmdate('Y-m-d H:i:s', $this->now - 600)]);
        $this->call(['ssn'], [], ['app_id' => 6]);
        $this->call(['ssn'], [], ['app_id' => 6] + $this->at(self::AFTER));
        $this->assertEquals(['key|6|deleted' => [null, 1, 1, 0], 'agent|6|there' => ['Claims assistant', 1, 1, 0]], $this->record());
    }

    public function testTheReadersOfAFindingHaveTheirOwnCallsOnly(): void
    {
        $this->givenAgain();
        $readers = function (): array {
            $out = [];
            foreach (BaselineService::readers('hipaa', 'masking.mode')['readers'] as $reader) {
                foreach ($reader['tables'] as $table) {
                    $this->assertSame((int)$table['reads'], $table['filter'] === null ? 0 : $this->listed($table['filter']), $reader['name']);
                }
                $out[$reader['name']] = $reader['reads'];
            }

            return $out;
        };
        $this->call(['ssn'], [], ['user_id' => 2]);
        $this->assertSame([0, 0], [$readers()['Dashboard'], $readers()['Rio Reader']]);
        $this->call(['ssn'], [], ['user_id' => 2] + $this->at(self::AFTER));
        $this->assertSame([1, 1], [$readers()['Dashboard'], $readers()['Rio Reader']]);
    }

    public function testTheLastReadIsOneOfItsOwn(): void
    {
        $this->givenAgain();
        $last = fn (): array => array_map(static fn (array $c): ?string => $c['last_read_at'], array_intersect_key(self::byId((new CallersHandler())->get()), ['key|4' => 1, 'person|2:1' => 1]));
        $this->call(['ssn'], [], ['user_id' => 2]);
        $this->assertEquals(['key|4' => null, 'person|2:1' => null], $last());
        $this->call(['ssn'], [], ['user_id' => 2] + $this->at(self::AFTER));
        $at = gmdate('Y-m-d\TH:i:s\Z', $this->now - self::AFTER);
        $this->assertEquals(['key|4' => $at, 'person|2:1' => $at], $last());
    }
}
