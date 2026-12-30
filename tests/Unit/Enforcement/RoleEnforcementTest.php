<?php

declare(strict_types=1);

namespace DreamFactory\Core\Masking\Tests\Unit\Enforcement;

use DreamFactory\Core\Exceptions\BadRequestException;
use DreamFactory\Core\Masking\Enforcement\AnsweredFields;
use DreamFactory\Core\Masking\Enforcement\CachedAnswers;
use DreamFactory\Core\Masking\Enforcement\Listener;
use DreamFactory\Core\Masking\Enforcement\SpecMiddleware;
use DreamFactory\Core\Masking\Support\PolicyVersion;
use DreamFactory\Core\Masking\Support\Settings;
use DreamFactory\Core\Masking\Support\Tables;
use DreamFactory\Core\Masking\Tests\Unit\Platform\ActsAsCaller;
use DreamFactory\Core\Events\PreProcessApiEvent;
use DreamFactory\Core\Utility\ServiceResponse;
use Illuminate\Http\Request;
use Illuminate\Http\Response;
use Illuminate\Support\Facades\Cache;
use PHPUnit\Framework\Attributes\DataProvider;

/** Masking for the callers of one role while the mode is Off or Preview, and the fields of an answer. */
final class RoleEnforcementTest extends EnforcementHarness
{
    use ActsAsCaller;

    protected function setUp(): void
    {
        parent::setUp();
        $this->db()->table('role')->insert([['id' => 1, 'name' => 'support'], ['id' => 2, 'name' => 'billing']]);
        $this->db()->table(Tables::ROLE_ACCESS)->insert(['role_id' => 1, 'enabled' => false, 'scope' => 'except_restricted', 'enforce' => true]);
        PolicyVersion::bump();
        $this->asRole(1);
    }

    private function asRole(int $id): void
    {
        $this->actAs(null, false, $id, 7);
    }

    private function read(array $params = []): ServiceResponse
    {
        return $this->tableFlow($this->request('GET', $params), new ServiceResponse(['resource' => [$this->record()]]), 'customers');
    }

    public static function modes(): array
    {
        return ['off' => ['off'], 'preview' => ['preview']];
    }

    #[DataProvider('modes')]
    public function testTheRoleIsMaskedAndOthersAreNot(string $mode): void
    {
        Settings::set('mode', $mode);
        $response = $this->read();
        $row = $response->getContent()['resource'][0];
        $this->assertStringNotContainsString('jane', json_encode($row));
        $this->assertStringNotContainsString(self::SSN, json_encode($row));
        $this->assertSame('gold', $row['tier']);
        $this->assertSame('name, email, ssn', $response->getHeaders()[Listener::HEADER_MASKED_FIELDS]);
        $this->assertSame(0, $this->db()->table(Tables::ACTIVITY)->where('kind', 'preview')->count(), 'masked, not "would mask"');

        $this->asRole(2);
        $this->assertSame($this->record(), $this->read()->getContent()['resource'][0]);
        $this->assertSame($mode === 'preview' ? 1 : 0, $this->db()->table(Tables::ACTIVITY)->where('kind', 'preview')->count());
    }

    public function testACallWithoutSuchARoleNeedsNoQuery(): void
    {
        $this->db()->table(Tables::ROLE_ACCESS)->delete();
        PolicyVersion::bump();
        Settings::set('mode', 'off');
        $this->asRole(2);
        $this->read(); // reads the settings
        $this->forgetMemos(); // the next request: what is left is the cache
        $this->asRole(2);
        $this->db()->flushQueryLog();
        $this->db()->enableQueryLog();
        $this->read();
        $this->assertSame([], array_column($this->db()->getQueryLog(), 'query'));
    }

    #[DataProvider('modes')]
    public function testItsFiltersAndSortsFollowTheRole(string $mode): void
    {
        Settings::set('mode', $mode);
        $request = $this->request('GET', ['filter' => "ssn = '123-45-6789'", 'order' => 'ssn']);
        $this->tableFlow($request, null, 'customers');
        $this->assertNotSame("ssn = '123-45-6789'", $request->getParameter('filter'));
        $this->assertNotSame('ssn', $request->getParameter('order'));

        $this->asRole(2);
        $request = $this->request('GET', ['filter' => "ssn = '123-45-6789'", 'order' => 'ssn']);
        $this->tableFlow($request, null, 'customers');
        $this->assertSame(["ssn = '123-45-6789'", 'ssn'], [$request->getParameter('filter'), $request->getParameter('order')]);
    }

    public function testRelatedRecordsFollowTheRole(): void
    {
        $this->defineTable('orders', [['id', 'id', 'clear', null, null], ['customer_id', 'integer', 'clear', null, null]], [
            ['name' => 'customers_by_customer_id', 'type' => 'belongs_to', 'field' => ['customer_id'], 'ref_service_id' => 10, 'ref_table' => 'customers', 'ref_field' => ['id']],
        ]);
        Settings::set('mode', 'off');
        $answer = fn () => $this->tableFlow($this->request('GET', ['related' => '*']),
            new ServiceResponse(['resource' => [['id' => 1, 'customer_id' => 1, 'customers_by_customer_id' => $this->record()]]]), 'orders')->getContent();
        $this->assertStringNotContainsString('jane@x.io', json_encode($answer()));
        $this->asRole(2);
        $this->assertStringContainsString('jane@x.io', json_encode($answer(), JSON_UNESCAPED_SLASHES));
    }

    /** A link has the same value on both ends, so a masked end is not shown by the records of the other one. */
    public function testRelatedRecordsDoNotShowTheValueOfAMaskedLink(): void
    {
        $by = fn (string $name, string $type, string $field, string $table, string $ref) => ['name' => $name, 'type' => $type, 'field' => [$field], 'ref_service_id' => 10, 'ref_table' => $table, 'ref_field' => [$ref]];
        $id = fn (string $name, string $verdict) => $verdict === 'masked' ? [$name, 'integer', 'masked', 'national_id', 'restricted'] : [$name, 'integer', 'clear', null, null];
        $define = function (string $visitor, string $person) use ($by, $id): void {
            foreach (['visits', 'people'] as $table) {
                $this->db()->table(Tables::COLUMN)->where('table_name', $table)->delete();
            }
            $this->defineTable('visits', [['id', 'id', 'clear', null, null], $id('person_id', $visitor)], [$by('people_by_person_id', 'belongs_to', 'person_id', 'people', 'pid')]);
            $this->defineTable('people', [$id('pid', $person), ['town', 'string', 'clear', null, null]], [$by('visits_by_person_id', 'has_many', 'pid', 'visits', 'person_id')]);
            PolicyVersion::bump();
            $this->forgetMemos();
            $this->asRole(1);
        };
        $visit = ['id' => 1, 'person_id' => 42, 'people_by_person_id' => ['pid' => 42, 'town' => 'Austin', 'visits_by_person_id' => [['id' => 1, 'person_id' => 42]]]];
        $read = fn (string $table, array $row) => $this->tableFlow($this->request('GET', ['related' => '*']), new ServiceResponse(['resource' => [$row]]), $table);
        Settings::set('mode', 'off');

        $define('masked', 'clear');
        $answer = $read('visits', $visit);
        $this->assertNull($answer->getContent()['resource'][0]['people_by_person_id']);
        $this->assertStringNotContainsString('42', json_encode($answer->getContent()));
        $this->assertSame('person_id, people_by_person_id', $answer->getHeaders()[Listener::HEADER_MASKED_FIELDS]);
        $person = $read('people', $visit['people_by_person_id'])->getContent()['resource'][0];
        $this->assertSame(42, $person['pid'], 'not masked in this table');
        $this->assertNotSame(42, $person['visits_by_person_id'][0]['person_id']);

        $define('clear', 'masked');
        $answer = $read('people', $visit['people_by_person_id']);
        $this->assertSame([], $answer->getContent()['resource'][0]['visits_by_person_id']);
        $this->assertStringNotContainsString('42', json_encode($answer->getContent()));

        // Masked on both ends or on none, the records come as before.
        $define('masked', 'masked');
        $answer = $read('visits', $visit)->getContent()['resource'][0];
        $this->assertSame('Austin', $answer['people_by_person_id']['town']);
        $this->assertSame($answer['person_id'], $answer['people_by_person_id']['pid']);
        $this->assertStringNotContainsString('42', json_encode($answer));
        $define('clear', 'clear');
        $this->assertSame($visit, $read('visits', $visit)->getContent()['resource'][0]);

        $define('masked', 'clear');
        $this->asRole(2);
        $this->assertSame($visit, $read('visits', $visit)->getContent()['resource'][0], 'another role');
    }

    public function testServicesThatKeepAnswersKeepOnePerView(): void
    {
        Settings::set('mode', 'off');
        $keeps = fn (string $service, bool $on) => Cache::put('service_mgr:' . $service, ['config' => ['cache_enabled' => $on]]);
        array_map(fn (string $service) => $keeps($service, true), ['crm', 'mongo', 'report', 'system']);
        $none = null;
        $view = function (string $name, string $verb = 'GET', array $params = []) use (&$none): ?string {
            $request = $this->request($verb, $params);
            $this->listener->onPreProcess(new PreProcessApiEvent($name . '.' . strtolower($verb), $request, $none, 'customers'));

            return $request->getParameter(CachedAnswers::PARAMETER);
        };
        $masked = $view('report');
        $this->assertNotNull($masked);
        $this->assertSame($masked, $view('report', 'GET', [CachedAnswers::PARAMETER => 'mine']), 'not chosen by the caller');
        $this->assertSame($masked, $view('crm._table.{table_name}'));
        $this->assertSame($masked, $view('mongo._table.{table_name}'), 'may hold related records of another database');
        $this->assertNull($view('system.role'));
        $this->assertNull($view('report', 'POST'));
        $this->asRole(2);
        $this->assertNull($view('report'), 'real values: as before');

        // On: a view of its own for real values except restricted ones, none for all of them.
        $this->db()->table(Tables::ROLE_ACCESS)->insert(['role_id' => 2, 'enabled' => true, 'scope' => 'except_restricted']);
        Settings::set('mode', 'on');
        $partly = $view('report');
        $this->asRole(1);
        $this->assertNotContains($partly, [null, $masked, $view('report')]);
        $this->assertNotSame($masked, $view('report'), 'the settings changed');
        $this->db()->table(Tables::ROLE_ACCESS)->where('role_id', 2)->update(['scope' => 'all']);
        PolicyVersion::bump();
        $this->asRole(2);
        $this->assertNull($view('report'));

        $this->asRole(1);
        $keeps('report', false);
        $this->assertNull($view('report'), 'nothing is kept');
    }

    public function testTheModelFollowsTheRole(): void
    {
        Settings::set('mode', 'off');
        $spec = Request::create('/api/v2/crm/_spec?model=true');
        $answer = fn () => (string)(new SpecMiddleware())->handle($spec, fn () => new Response('not a model', 200))->getContent();
        $this->assertStringContainsString('withheld', $answer(), 'checked, and what cannot be checked is not sent');
        $this->asRole(2);
        $this->assertSame('not a model', $answer());
    }

    public function testSampleRowsForADraftAreRefused(): void
    {
        Settings::set('mode', 'off');
        $none = null;
        $draft = function (bool $samples) use (&$none): void {
            $request = $this->request('POST', [], ['ai_service' => 'ai', 'include_samples' => $samples]);
            $this->listener->onPreProcess(new PreProcessApiEvent('system.semantic', $request, $none, 'crm/_draft'));
        };
        $draft(false);
        $this->asRole(2);
        $draft(true);
        $this->asRole(1);
        $this->expectException(BadRequestException::class);
        $draft(true);
    }

    // ---------------------------------------------------------------- request attribute dm.fields

    private function fields(): ?array
    {
        AnsweredFields::publish();

        return $this->app['request']->attributes->get(AnsweredFields::ATTRIBUTE);
    }

    public function testTheFieldsOfAnAnswer(): void
    {
        Settings::set('mode', 'off');
        $this->read();
        $this->assertSame(['masked' => ['name', 'email', 'ssn'], 'real' => [], 'none' => []], $this->fields());

        foreach (['off', 'preview'] as $mode) {
            Settings::set('mode', $mode);
            $this->app->instance('request', Request::create('/api/v2/crm/_table/customers'));
            $this->asRole(2);
            $this->read();
            $this->assertSame(['masked' => [], 'real' => ['name', 'email', 'ssn'], 'none' => []], $this->fields(), $mode);
        }

        // On, with real values except restricted ones.
        $this->db()->table(Tables::ROLE_ACCESS)->insert(['role_id' => 2, 'enabled' => true, 'scope' => 'except_restricted']);
        Settings::set('mode', 'on');
        $this->read();
        $this->assertSame(['masked' => ['ssn'], 'real' => ['name', 'email'], 'none' => []], $this->fields());
        $this->tableFlow($this->request('GET'), new ServiceResponse(['resource' => [['id' => 1, 'tier' => 'gold']]]), 'customers');
        $this->assertSame(['masked' => [], 'real' => [], 'none' => []], $this->fields());
    }

    public function testNotKnown(): void
    {
        $this->defineTable('fresh', [['email', 'string', null, null, null]]);
        Settings::set('mode', 'off');
        $this->asRole(2);
        $this->app->instance('request', Request::create('/api/v2/crm/_table/fresh'));
        $this->tableFlow($this->request('GET'), new ServiceResponse(['resource' => [['email' => 'a@b.io']]]), 'fresh');
        $this->assertNull($this->fields(), 'no scan has read the table');
        $this->app->instance('request', Request::create('/api/v2/crm/_table/customers'));
        $this->tableFlow($this->request('GET'), new ServiceResponse(['error' => ['message' => 'x']], null, 404), 'customers');
        $this->assertNull($this->fields(), 'an error');
        $this->app->instance('request', Request::create('/api/v2/myscript'));
        $this->read();
        $this->assertNull($this->fields(), 'a call of a script, not of the client');
    }

    public function testAtMostTwentyNames(): void
    {
        $columns = [];
        for ($i = 0; $i < 30; $i++) {
            $columns[] = ["email_$i", 'string', 'masked', 'email', 'identity'];
        }
        $this->defineTable('wide', $columns);
        Settings::set('mode', 'off');
        $this->app->instance('request', Request::create('/api/v2/crm/_table/wide'));
        $this->tableFlow($this->request('GET'), new ServiceResponse(['resource' => [array_fill_keys(array_column($columns, 0), 'a@b.io')]]), 'wide');
        $this->assertCount(20, $this->fields()['masked']);
    }
}
