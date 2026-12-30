<?php

namespace DreamFactory\Core\Masking\Tests\Unit\Baselines;

use DreamFactory\Core\Masking\Baselines\BaselineService;
use DreamFactory\Core\Masking\Decisions\YesRecords;
use DreamFactory\Core\Masking\Resources\Handlers\CallersHandler;
use DreamFactory\Core\Masking\Support\Tables;
use DreamFactory\Core\Masking\Tests\TestCase;
use DreamFactory\Core\Masking\Tests\Unit\Decisions\PeopleWhoDecide;

/** Who gets personal columns as they are stored while masking is on, and what the checks say about it. */
final class RealReadersTest extends TestCase
{
    use PeopleWhoDecide;

    /** New keys get covered values, everybody there was keeps what they get. */
    private function newKeysCovered(): void
    {
        $this->db()->table('dm_column')->where('column_name', 'misc')->delete();
        $this->db()->table(Tables::COLUMN)->update(['scanned_at' => '2026-12-28 00:00:00']);
        $this->patch(['new_keys' => 'masked']);
    }

    private function patch(array $body): void
    {
        (new CallersHandler())->patch($body);
        $this->fresh();
    }

    private function check(string $id): array
    {
        $this->fresh();

        return array_column(BaselineService::detail('hipaa')['controls'], null, 'id')[$id];
    }

    private function why(string $who, string $kind): void
    {
        YesRecords::make(['who' => $who, 'service' => 'claims', 'kind' => $kind, 'answer' => 'real', 'why' => 'Letters go to members']);
    }

    public function testCoveredValuesForNewKeysAreNotEnough(): void
    {
        $this->newKeysCovered();
        $c = $this->check('masking.mode');
        $this->assertSame(['fail', 'real_without_reason', 'Personal data is returned as real values'], [$c['status'], $c['code'], $c['open_title']]);
        // Two keys, two agents and a person; AI as an administrator has no MCP server to come in by.
        $this->assertSame(['callers' => 5, 'columns' => 5, 'with_reason' => 0], $c['params']);
        $this->assertStringContainsString('Dashboard', $c['detail']);
        $this->assertStringContainsString('Claims assistant', $c['detail']);
        $this->assertSame(['kind' => 'link', 'route' => '/api-security/data-masking?tab=access'], $c['fix']);
    }

    public function testWithAReasonForEachItPassesAndSaysSo(): void
    {
        $this->newKeysCovered();
        $this->patch(['changes' => [['who' => 'role:2', 'values' => 'masked'], ['who' => 'role:3', 'values' => 'masked'], ['who' => 'role:3:ai', 'values' => 'masked'], ['who' => 'role:1:ai', 'values' => 'masked']]]);
        $this->why('role:1', 'email');
        $this->why('role:1', 'national_id');
        $this->why('role:1', 'date_of_birth');
        $c = $this->check('masking.mode');
        $this->assertSame(['real_without_reason', ['callers' => 2, 'columns' => 1, 'with_reason' => 0]], [$c['code'], $c['params']], 'one kind has none yet');
        $this->why('role:1', 'special_category');
        $c = $this->check('masking.mode');
        $this->assertSame(['pass', 'reasons', ['callers' => 2, 'columns' => 5]], [$c['status'], $c['code'], $c['params']]);
        $this->assertSame('Masking is on, with 2 exceptions: these callers get 5 personal columns as stored, each with a recorded reason: Dashboard, Rio Reader.', $c['detail']);
        // "Never" has no exceptions.
        $this->assertSame('fail', $this->check('access.roles_restricted')['status']);
        // A column found later is not in the record.
        $this->db()->table(Tables::COLUMN)->insert(['service_id' => 1, 'table_name' => 'claims', 'column_name' => 'phone', 'verdict' => 'masked', 'class' => 'phone', 'tier' => 'identity', 'score' => 90, 'source' => 'detected', 'db_type' => 'varchar(40)', 'ordinal' => 9]);
        $this->assertSame(['callers' => 2, 'columns' => 1, 'with_reason' => 0], $this->check('masking.mode')['params']);
        $this->db()->table(Tables::COLUMN)->where('column_name', 'phone')->delete();
        // Nor does one count that has ended.
        YesRecords::end((int)YesRecords::open()->where('class', 'email')->value('id'));
        $this->assertSame('real_without_reason', $this->check('masking.mode')['code']);
    }

    public function testNobodyGetsRealValues(): void
    {
        $this->newKeysCovered();
        $this->patch(['changes' => array_map(static fn (string $who): array => ['who' => $who, 'values' => 'masked'], ['role:1', 'role:2', 'role:3', 'role:1:ai', 'role:2:ai', 'role:3:ai'])]);
        $c = $this->check('masking.mode');
        $this->assertSame(['pass', 'ok', 'Masking is on.'], [$c['status'], $c['code'], $c['detail']]);
        // A key that is switched off counts for nothing.
        $this->patch(['changes' => [['who' => 'role:2', 'columns' => [['service' => 'claims', 'table' => 'members', 'column' => 'ssn', 'values' => 'real']]]]]);
        $this->assertSame(['callers' => 1, 'columns' => 1, 'with_reason' => 0], $this->check('masking.mode')['params']);
        $this->assertSame('fail', $this->check('access.roles_restricted')['status']);
        $this->db()->table('app')->where('id', 5)->update(['is_active' => false]);
        $this->assertSame('pass', $this->check('masking.mode')['status']);
    }

    /** An agent gets through its role what is set for the role. */
    public function testAnAgentWithTheColumnsOfItsRole(): void
    {
        $this->newKeysCovered();
        $this->patch(['changes' => array_map(static fn (string $who): array => ['who' => $who, 'values' => 'masked'], ['role:1', 'role:2', 'role:3', 'role:1:ai', 'role:2:ai', 'role:3:ai'])]);
        $this->patch(['changes' => [['kind' => 'agent_as_admin', 'id' => 'admins', 'values' => 'masked']]]);
        $this->assertSame('pass', $this->check('access.ai')['status']);
        $this->patch(['changes' => [['who' => 'role:3:ai', 'columns' => [['service' => 'claims', 'table' => 'members', 'column' => 'email', 'values' => 'real']]]]]);
        $c = $this->check('access.ai');
        $this->assertSame(['fail', 'some_columns'], [$c['status'], $c['code']]);
        $this->assertStringContainsString('Claims assistant', $c['detail']);
        $this->assertSame(0, $c['params']['with_reason']);
        $this->why('role:3:ai', 'email');
        $c = $this->check('access.ai');
        $this->assertSame(['fail', 1], [$c['status'], $c['params']['with_reason']]);
    }

    public function testTheListOfReadersSaysTheSameBefore(): void
    {
        $this->newKeysCovered();
        $found = BaselineService::readers('hipaa', 'masking.mode');
        $this->assertNull($found['still_open'], 'covered for all of them, it is met');
        $this->assertSame(3, array_column($found['readers'], 'without_reason', 'id')['5']);
        $this->why('role:2', 'email');
        $this->assertSame(2, array_column(BaselineService::readers('hipaa', 'masking.mode')['readers'], 'without_reason', 'id')['5']);
        // Before anything is stored: only new keys covered.
        $open = BaselineService::readers('hipaa', 'masking.mode', ['new_keys' => 'masked'])['still_open'];
        $this->assertSame($this->check('masking.mode')['detail'], $open['detail']);
        $this->assertSame('real_without_reason', $open['code']);
    }
}
