<?php

declare(strict_types=1);

namespace DreamFactory\Core\Masking\Tests\Unit\Enforcement;

use DreamFactory\Core\Events\PreProcessApiEvent;
use DreamFactory\Core\Masking\Enforcement\CachedAnswers;
use DreamFactory\Core\Masking\Enforcement\Listener;
use DreamFactory\Core\Masking\Support\AccessRules;
use DreamFactory\Core\Masking\Support\CallerColumns;
use DreamFactory\Core\Masking\Support\PolicyVersion;
use DreamFactory\Core\Masking\Support\Settings;
use DreamFactory\Core\Masking\Support\Tables;
use DreamFactory\Core\Masking\Tests\Unit\Platform\ActsAsCaller;
use DreamFactory\Core\Utility\ServiceResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Cache;

/** Data calls of a caller that gets single columns otherwise than in general. */
final class CallerColumnsFlowTest extends EnforcementHarness
{
    use ActsAsCaller;

    protected function setUp(): void
    {
        parent::setUp();
        $this->db()->table('role')->insert([['id' => 1, 'name' => 'support'], ['id' => 2, 'name' => 'billing']]);
    }

    /** @param array<string,string|array> $columns "customers.ssn" => masked|real, or [masked, class] */
    private function columns(string $who, array $columns): void
    {
        $after = [];
        foreach ($columns as $name => $gets) {
            [$table, $column] = explode('.', $name);
            [$gets, $class] = (array)$gets + [1 => null];
            $after[$who][CallerColumns::place(10, $table, $column)] = ['gets' => $gets, 'class' => $class];
        }
        CallerColumns::store([], $after, 'test');
        PolicyVersion::bump();
        $this->forgetMemos();
    }

    private function asRole(int $id): void
    {
        $this->actAs(null, false, $id, 7);
    }

    private function read(array $params = [], ?array $record = null, string $table = 'customers'): ServiceResponse
    {
        return $this->tableFlow($this->request('GET', $params), new ServiceResponse(['resource' => [$record ?? $this->record()]]), $table);
    }

    private function row(): array
    {
        return $this->read()->getContent()['resource'][0];
    }

    public function testOneMaskedColumnInEveryMode(): void
    {
        $this->columns('role:1', ['customers.ssn' => 'masked']);
        foreach (['off', 'preview'] as $mode) {
            Settings::set('mode', $mode);
            $this->asRole(1);
            $answer = $this->read();
            $row = $answer->getContent()['resource'][0];
            $this->assertNotSame(self::SSN, $row['ssn'], $mode);
            $this->assertSame(array_replace($this->record(), ['ssn' => $row['ssn']]), $row, 'nothing else is masked');
            $this->assertSame('ssn', $answer->getHeaders()[Listener::HEADER_MASKED_FIELDS]);
            $this->asRole(2);
            $this->assertSame($this->record(), $this->row());
        }
    }

    public function testAColumnOfNewKeysAndScripts(): void
    {
        $this->columns('new', ['customers.ssn' => 'masked']);
        $this->columns('role:1', ['customers.ssn' => 'real']);
        Settings::set('mode', 'preview');
        foreach ([null, 2] as $role) { // a script, and a role made from now on
            $this->actAs(null, false, $role, $role === null ? null : 7);
            $row = $this->row();
            $this->assertNotSame(self::SSN, $row['ssn']);
            $this->assertSame(array_replace($this->record(), ['ssn' => $row['ssn']]), $row, 'nothing else is masked');
        }
        $this->asRole(1);
        $this->assertSame($this->record(), $this->row());
    }

    public function testOneRealColumnWhereEverythingIsMasked(): void
    {
        $this->columns('role:1', ['customers.email' => 'real']);
        $this->asRole(1);
        $row = $this->row();
        $this->assertSame('jane@x.io', $row['email']);
        $this->assertNotSame('Jane Doe', $row['name']);
        $this->assertNotSame(self::SSN, $row['ssn']);
        $this->asRole(2);
        $this->assertNotSame('jane@x.io', $this->row()['email']);
        // The AI sessions of the role get their own.
        $this->asRole(1);
        $this->asAiSession();
        $this->assertNotSame('jane@x.io', $this->row()['email']);
    }

    public function testFiltersAndSortsFollowTheColumn(): void
    {
        $this->columns('role:1', ['customers.ssn' => 'masked']);
        Settings::set('mode', 'off');
        $this->asRole(1);
        $request = $this->request('GET', ['filter' => "ssn = '" . self::SSN . "'", 'order' => 'ssn']);
        $this->tableFlow($request, null, 'customers');
        $this->assertStringNotContainsString(self::SSN, (string)$request->getParameter('filter'));
        $this->assertNotSame('ssn', $request->getParameter('order'));
        $request = $this->request('GET', ['filter' => "email like 'jane%'", 'order' => 'email']);
        $this->tableFlow($request, null, 'customers');
        $this->assertSame(["email like 'jane%'", 'email'], [$request->getParameter('filter'), $request->getParameter('order')]);
    }

    public function testAKeyMaskedForTheSakeOfALinkedOne(): void
    {
        $this->db()->table(Tables::COLUMN)->where('column_name', 'id')->update(['db_type' => 'int', 'key_kind' => 'primary']);
        $this->columns('role:1', ['customers.id' => ['masked', 'national_id']]);
        Settings::set('mode', 'off');
        $this->asRole(1);
        $row = $this->row();
        $this->assertIsInt($row['id']);
        $this->assertLessThan(0, $row['id'], 'a stand-in number');
        $this->assertSame('jane@x.io', $row['email']);
        $this->asRole(2);
        $this->assertSame(1, $this->row()['id']);
    }

    public function testFieldsMadeFromAMaskedColumn(): void
    {
        $this->defineTable('people', [
            ['ssn', 'string', 'masked', 'national_id', 'restricted'],
            ['email', 'string', 'masked', 'email', 'identity'],
            ['ssn_copy', 'string', null, null, null, ['db_function' => [['use' => ['SELECT'], 'function' => 'UPPER(ssn)', 'function_type' => 'database']]]],
            ['mail_copy', 'string', null, null, null, ['db_function' => [['use' => ['SELECT'], 'function' => 'UPPER(email)', 'function_type' => 'database']]]],
        ]);
        $this->columns('role:1', ['people.ssn' => 'masked']);
        Settings::set('mode', 'off');
        $this->asRole(1);
        $record = ['ssn' => self::SSN, 'email' => 'jane@x.io', 'ssn_copy' => self::SSN, 'mail_copy' => 'JANE@X.IO'];
        $row = $this->read([], $record, 'people')->getContent()['resource'][0];
        $this->assertStringNotContainsString(self::SSN, json_encode($row));
        $this->assertSame(['jane@x.io', 'JANE@X.IO'], [$row['email'], $row['mail_copy']]);
    }

    public function testRelatedRecords(): void
    {
        $this->defineTable('orders', [['id', 'id', 'clear', null, null], ['customer_id', 'integer', 'clear', null, null]], [
            ['name' => 'customers_by_customer_id', 'type' => 'belongs_to', 'field' => ['customer_id'], 'ref_service_id' => 10, 'ref_table' => 'customers', 'ref_field' => ['id']],
        ]);
        $this->columns('role:1', ['customers.ssn' => 'masked']);
        Settings::set('mode', 'off');
        $this->asRole(1);
        $answer = $this->tableFlow($this->request('GET', ['related' => '*']),
            new ServiceResponse(['resource' => [['id' => 1, 'customer_id' => 1, 'customers_by_customer_id' => $this->record()]]]), 'orders')->getContent();
        $this->assertStringNotContainsString(self::SSN, json_encode($answer));
        $this->assertStringContainsString('jane@x.io', json_encode($answer, JSON_UNESCAPED_SLASHES));
    }

    public function testRoutinesFollowTheColumnByName(): void
    {
        $this->columns('role:1', ['customers.ssn' => 'masked']);
        Settings::set('mode', 'off');
        $this->asRole(1);
        $rows = $this->tableFlow($this->request('GET'), new ServiceResponse([$this->record()]), 'find_customers', '_proc', '{procedure_name}')->getContent();
        $this->assertNotSame(self::SSN, $rows[0]['ssn']);
        $this->assertSame('jane@x.io', $rows[0]['email']);

        $this->db()->table(Tables::CALLER_COLUMN)->delete();
        $this->columns('role:1', ['customers.email' => 'real']);
        Settings::set('mode', 'on');
        $this->asRole(1);
        $record = $this->record() + ['remark' => 'write to joe@x.io'];
        $rows = $this->tableFlow($this->request('GET'), new ServiceResponse([$record]), 'find_customers', '_proc', '{procedure_name}')->getContent();
        $this->assertSame('jane@x.io', $rows[0]['email']);
        $this->assertNotSame(self::SSN, $rows[0]['ssn']);
        $this->assertStringNotContainsString('joe@x.io', $rows[0]['remark']);
    }

    public function testKeptAnswersAreTheirOwn(): void
    {
        $this->columns('role:1', ['customers.ssn' => 'masked']);
        Settings::set('mode', 'off');
        Cache::put('service_mgr:crm', ['config' => ['cache_enabled' => true]]);
        $view = function (): ?string {
            $none = null;
            $request = $this->request('GET');
            $this->listener->onPreProcess(new PreProcessApiEvent('crm._table.{table_name}.get', $request, $none, 'customers'));

            return $request->getParameter(CachedAnswers::PARAMETER);
        };
        $this->asRole(1);
        $this->assertNotNull($view());
        $this->asRole(2);
        $this->assertNull($view());
    }

    public function testAnotherCallerNeedsNoQueryAndTheOneNoSecondRead(): void
    {
        $this->columns('role:1', ['customers.ssn' => 'masked']);
        Settings::set('mode', 'off');
        foreach ([2, 1] as $role) {
            $this->asRole($role);
            $this->read();
            $this->forgetMemos(); // the next request: what is left is the cache
            $this->asRole($role);
            $this->db()->flushQueryLog();
            $this->db()->enableQueryLog();
            $this->read();
            $this->assertSame([], array_filter(array_column($this->db()->getQueryLog(), 'query'), static fn (string $q) => str_contains($q, 'dm_')), "role $role");
            $this->db()->disableQueryLog();
        }
    }

    public function testATestFromTheAdminInterfaceIsNamedSo(): void
    {
        Settings::set('mode', 'preview');
        config(['app.key' => 'base64:' . base64_encode(str_repeat('k', 32))]);
        \Illuminate\Support\Facades\Cache::put('user:2', ['id' => 2, 'is_sys_admin' => true], 60);
        $mark = \DreamFactory\Core\Utility\TestMark::make(2);
        // recognised by the mark of the server
        foreach ([[], ['HTTP_X_DREAMFACTORY_CONSOLE' => $mark], ['HTTP_X_DREAMFACTORY_CONSOLE' => '1']] as $headers) {
            $this->app->instance('request', Request::create('/api/v2/crm/_table/customers', 'GET', [], [], [], $headers));
            $this->actAs(2, false, 1, 7);
            $this->read();
        }
        $entries = $this->db()->table(Tables::ACTIVITY)->where('kind', 'preview')->orderBy('id')->get();
        $this->assertSame(['User 2', 'Test by User 2'], $entries->pluck('actor')->all()); // the third is the first again
        $this->assertStringNotContainsString(explode('.', $mark)[2], $entries->toJson());
    }

    public function testStoredAsItIsRead(): void
    {
        $this->columns('role:1', ['customers.ssn' => 'masked', 'customers.email' => 'real']);
        $this->assertCount(2, AccessRules::stored()->columns['role:1']);
    }
}
