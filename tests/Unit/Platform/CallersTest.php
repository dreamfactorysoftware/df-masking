<?php

namespace DreamFactory\Core\Masking\Tests\Unit\Platform;

use DreamFactory\Core\Exceptions\BadRequestException;
use DreamFactory\Core\Exceptions\ConflictResourceException;
use DreamFactory\Core\Exceptions\ForbiddenException;
use DreamFactory\Core\Exceptions\NotFoundException;
use DreamFactory\Core\Masking\Baselines\Readers;
use DreamFactory\Core\Masking\Callers\CallerList;
use DreamFactory\Core\Masking\Callers\CallerPlan;
use DreamFactory\Core\Masking\Resources\Handlers\AccessHandler;
use DreamFactory\Core\Masking\Resources\Handlers\CallersHandler;
use DreamFactory\Core\Masking\Resources\Handlers\OverviewHandler;
use DreamFactory\Core\Masking\Support\AccessRules;
use DreamFactory\Core\Masking\Support\EffectiveValues;
use DreamFactory\Core\Masking\Support\RoleEnforcement;
use DreamFactory\Core\Masking\Support\Settings;
use DreamFactory\Core\Masking\Support\Subject;
use DreamFactory\Core\Masking\Support\Tables;
use DreamFactory\Core\Masking\Tests\TestCase;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Schema;

/** GET and PATCH callers: masked or real for every caller, and for new keys. */
final class CallersTest extends TestCase
{
    use ActsAsCaller;
    use CallersOfAnInstance;

    private static function values(array $state): array
    {
        return array_map(static fn (array $c) => $c['values'] . ($c['except_restricted'] ? ' but restricted' : ''), self::byId($state));
    }

    private const EVERYBODY = ['key|4', 'key|5', 'agent|agent:8', 'agent|agent:9', 'agent_as_admin|admins', 'admins|admins', 'person|2:1'];

    private static function all(string $values, array $but = []): array
    {
        return array_replace(array_fill_keys(self::EVERYBODY, $values), $but);
    }

    private function patch(array $changes, ?string $newKeys = null, array $more = []): array
    {
        $list = [];
        foreach ($changes as $id => $values) {
            $list[] = array_combine(['kind', 'id'], explode('|', $id)) + ['values' => $values];
        }

        return (new CallersHandler())->patch(($list === [] ? [] : ['changes' => $list]) + ($newKeys === null ? [] : ['new_keys' => $newKeys]) + $more);
    }

    private function rules(): AccessRules
    {
        $this->forgetMemos();

        return AccessRules::stored();
    }

    public function testEverybodyAndWhatTheyRead(): void
    {
        $state = (new CallersHandler())->get();
        $this->assertSame(['new_keys', 'scripts', 'new_keys_columns', 'callers', 'defaults', 'version'], array_keys($state));
        $this->assertSame(['real', 'real'], [$state['new_keys'], $state['scripts']]);
        $this->assertEquals(self::all('real'), self::values($state));
        $callers = self::byId($state);
        $this->assertSame(['Rio Reader'], $callers['key|4']['people']);
        $this->assertSame(['Alex Admin'], $callers['agent|agent:9']['people']);
        $this->assertSame(['Alex Admin'], $callers['admins|admins']['people']);
        $this->assertSame(['Night report', 'Rio Reader'], $callers['key|4']['shared_with'], 'masking the key masks both');
        $this->assertSame([], $callers['agent|agent:8']['shared_with'], 'masking the agent alone does not touch the key');
        $this->assertSame(['members', 'claims'], array_column($callers['key|4']['reads'], 'table'), 'national ids first');
        $this->assertSame(['members'], array_column($callers['key|5']['reads'], 'table'));
        $this->assertSame([
            ['name' => 'ssn', 'class' => 'national_id', 'gets' => 'real', 'exception' => false, 'waits' => false, 'format' => null, 'example' => null],
            ['name' => 'email', 'class' => 'email', 'gets' => 'real', 'exception' => false, 'waits' => false, 'format' => null, 'example' => null],
        ], $callers['key|5']['reads'][0]['columns']);
    }

    public function testWhoMadeAKey(): void
    {
        $this->db()->table('app')->where('id', 5)->update(['created_by_id' => 1]);
        $byId = self::byId((new CallersHandler())->get());
        $this->assertSame(\DreamFactory\Core\Masking\Baselines\State::personName($this->db()->table('user')->where('id', 1)->first()), $byId['key|5']['created_by']);
        $this->assertNull($byId['admins|admins']['created_by']);
    }

    public function testOneTable(): void
    {
        $this->patch(['key|4' => 'masked']);
        $callers = self::byId((new CallersHandler())->get('claims', 'claims'));
        $column = $callers['key|4']['reads'][0]['columns'][0];
        $this->assertSame(['member_id', 'masked', 'number'], [$column['name'], $column['gets'], $column['format']]);
        $this->assertLessThan(0, (int)$column['example']);
        $this->assertSame('refused', $callers['key|5']['reads'][0]['columns'][0]['gets']);
        $this->assertSame([], self::byId((new CallersHandler())->get('claims', 'nothing'))['key|4']['reads']);
        $this->expectException(NotFoundException::class);
        (new CallersHandler())->get('elsewhere', 'claims');
    }

    public function testOneCallerIsMaskedInEveryModeAndNobodyElse(): void
    {
        $state = $this->patch(['key|5' => 'masked']);
        $this->assertEquals(self::all('real', ['key|5' => 'masked']), self::values($state));
        $this->assertSame([], $state['also_changed']);
        $this->actAs(null, false, 2, 5);
        $this->assertSame('on', RoleEnforcement::mode());
        $this->actAs(null, false, 1, 4);
        $this->assertSame('off', RoleEnforcement::mode());
        $this->actAs(1);
        $this->assertSame('off', RoleEnforcement::mode());
        $this->assertSame('Portal key now gets masked values', $this->db()->table(Tables::ACTIVITY)->orderByDesc('id')->value('text'));
    }

    public function testMaskingAKeyMasksWhoSharesItsRole(): void
    {
        $state = $this->patch(['key|4' => 'masked']);
        $this->assertEquals(self::all('real', ['key|4' => 'masked', 'agent|agent:8' => 'masked', 'person|2:1' => 'masked']), self::values($state));
        $this->assertSame(['Night report', 'Rio Reader'], array_column($state['also_changed'], 'name'));
    }

    public function testAnAgentAloneAndAdministrators(): void
    {
        $this->assertEquals(self::all('real', ['agent|agent:8' => 'masked']), self::values($this->patch(['agent|agent:8' => 'masked'])));
        $this->assertEquals(
            self::all('real', ['agent|agent:8' => 'masked', 'agent_as_admin|admins' => 'masked']),
            self::values($this->patch(['agent_as_admin|admins' => 'masked']))
        );
        $this->assertSame('off', RoleEnforcement::mode(), 'the administrator in person');
        $state = $this->patch(['admins|admins' => 'masked']);
        $this->assertSame('masked', self::values($state)['admins|admins']);
        $this->forgetMemos();
        $this->assertSame('on', RoleEnforcement::mode());
        $this->assertFalse(EffectiveValues::live()->getsReal(Subject::admin(1), 'identity'));
        $this->assertFalse(EffectiveValues::live()->applies(Subject::role(null)), 'scripts follow the mode');
    }

    public function testNewKeysChangeAloneAndBack(): void
    {
        $this->patch(['key|5' => 'masked']);
        $before = CallersHandler::version($this->rules());
        $state = $this->patch([], 'masked');
        $this->assertSame(['masked', 'masked'], [$state['new_keys'], $state['scripts']]);
        $this->assertEquals(self::all('real', ['key|5' => 'masked']), self::values($state), 'everybody keeps what they got');
        $this->assertSame([], $state['also_changed']);
        $this->assertFalse(EffectiveValues::live()->getsReal(Subject::role(77), 'quasi'), 'a role that comes later');
        $this->assertFalse(EffectiveValues::live()->getsReal(Subject::role(null), 'quasi'));
        $undone = (new CallersHandler())->patch(['previous' => $state['previous']]);
        $this->assertSame('real', $undone['new_keys']);
        $this->assertSame($before, CallersHandler::version($this->rules()));
    }

    public function testLeavingModeOnKeepsWhatIsMasked(): void
    {
        Settings::set(Settings::MODE, 'on');
        (new AccessHandler())->patch(['roles' => [['role_id' => 2, 'enabled' => true, 'scope' => 'except_restricted']]]);
        $this->assertEquals(self::all('masked', ['key|5' => 'real but restricted']), self::values((new CallersHandler())->get()));
        $state = $this->patch([], 'real');
        $this->assertEquals(self::all('masked', ['key|5' => 'real but restricted']), self::values($state));
        $this->assertSame('preview', Settings::mode());
        $this->assertTrue(EffectiveValues::live()->getsReal(Subject::role(77), 'restricted'));
    }

    public function testRealValuesForOneAgentOnly(): void
    {
        Settings::set(Settings::MODE, 'on');
        $state = $this->patch(['key|4' => 'real']);
        $this->assertEquals(self::all('masked', ['key|4' => 'real', 'person|2:1' => 'real']), self::values($state), 'its agent stays masked');
        $state = $this->patch(['agent|agent:8' => 'real']);
        $this->assertEquals(self::all('masked', ['key|4' => 'real', 'person|2:1' => 'real', 'agent|agent:8' => 'real']), self::values($state));
        $this->assertTrue($this->rules()->aiAdminsMasked);
        $this->assertSame('real', self::values($this->patch(['agent|agent:9' => 'real']))['agent|agent:9'], 'its role is used by nobody else');
        $this->assertSame('real', self::values((new CallersHandler())->get())['agent|agent:8']);
    }

    /** @return array<string,array{0:string,1:array<string,string>,2:string}> */
    public static function refusedProvider(): array
    {
        return [
            'an agent above its role' => ['on', ['agent|agent:8' => 'real'], "can't get more than its role"],
            'AI above administrators' => ['on', ['agent_as_admin|admins' => 'real'], 'while administrators are masked'],
            'two values for a role' => ['off', ['key|4' => 'masked', 'person|2:1' => 'real'], 'have the same role'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('refusedProvider')]
    public function testContradictionsChangeNothing(string $mode, array $changes, string $message): void
    {
        Settings::set(Settings::MODE, $mode);
        $before = $this->rules();
        try {
            $this->patch($changes + ['key|5' => 'masked']);
            $this->fail('accepted');
        } catch (BadRequestException $e) {
            $this->assertStringContainsString($message, $e->getMessage());
        }
        $this->assertEquals($before, $this->rules());
    }

    public function testBadInput(): void
    {
        foreach ([[], ['changes' => 'x'], ['new_keys' => 'some'], ['changes' => [['kind' => 'key']]], ['changes' => [['kind' => 'key', 'id' => 4, 'values' => 'no']]],
            ['restore' => []], ['restore' => ['mode' => 'maybe']], ['restore' => ['admins_masked' => 'yes']], ['restore' => ['roles' => [['role_id' => 99]]]],
            ['changes' => [['kind' => 'agent', 'id' => 'agent:9', 'values' => 'real', 'except_restricted' => true]]]] as $body) {
            try {
                (new CallersHandler())->patch($body);
                $this->fail(json_encode($body));
            } catch (BadRequestException $e) {
                $this->assertNotSame('', $e->getMessage());
            }
        }
        $this->expectException(NotFoundException::class);
        $this->patch(['key|99' => 'masked']);
    }

    public function testAStaleVersionAndNoScan(): void
    {
        $version = (new CallersHandler())->get()['version'];
        $this->assertSame('real', $this->patch(['key|5' => 'real'], null, ['version' => $version])['new_keys']);
        try {
            $this->patch(['key|5' => 'masked'], null, ['version' => $version]);
            $this->fail('accepted');
        } catch (ConflictResourceException $e) {
            $this->assertSame(CallersHandler::STALE_MESSAGE, $e->getMessage());
        }
        $this->db()->table(Tables::SCAN)->delete();
        $this->expectExceptionMessage(CallersHandler::SCAN_FIRST_MESSAGE);
        $this->patch(['key|5' => 'masked']);
    }

    public function testMaskingNeedsNoSpecialRightRealValuesTheSuperAdmin(): void
    {
        if (!class_exists('DreamFactory\\Core\\Compliance\\Models\\AdminUser')) {
            $this->markTestSkipped('needs df-compliance');
        }
        $this->db()->table('user')->insert(['id' => 3, 'name' => 'Root', 'email' => 'root@example.test', 'is_sys_admin' => true]);
        $this->designateRootAdmin(3);
        $state = $this->patch(['key|5' => 'masked', 'admins|admins' => 'masked'], 'masked');
        $this->assertEquals('masked', self::values($state)['key|5']);
        foreach ([fn () => $this->patch(['key|5' => 'real']), fn () => $this->patch([], 'real'), fn () => (new CallersHandler())->patch($state['previous'])] as $loosen) {
            try {
                $loosen();
                $this->fail('accepted');
            } catch (ForbiddenException $e) {
                $this->assertSame('Only the super admin can give access.', $e->getMessage());
            }
        }
    }

    public function testTheOtherSettingsKeepTheirMeaning(): void
    {
        $this->patch(['agent|agent:9' => 'masked', 'agent_as_admin|admins' => 'masked']);
        $access = (new AccessHandler())->patch(['ai' => 'same_as_admins']);
        $this->assertFalse($access['ai_admins_masked']);
        $this->assertFalse(array_column($access['roles'], 'enforce_ai', 'role_id')[3]);
        $this->patch(['admins|admins' => 'masked']);
        $this->assertFalse((new OverviewHandler())->overview()['you']['sees_real_values']);
        (new AccessHandler())->patch(['admins' => ['mode' => 'all']]);
        $this->assertSame('real', self::values((new CallersHandler())->get())['admins|admins']);
    }

    /** Masking somebody leaves the stored access of everybody as it is or takes some away, for any later mode. */
    public function testMaskingNeverStoresMoreAccess(): void
    {
        $this->patch(['key|4' => 'masked']);
        $this->assertSame('masked', $this->rules()->ai, 'its agent follows it, nothing to set for AI');
        mt_srand(11);
        $callers = CallerList::all(new \DreamFactory\Core\Masking\Callers\Reach());
        $pick = static fn (array $list) => $list[mt_rand(0, count($list) - 1)];
        $flag = static fn () => mt_rand(0, 2) === 0;
        for ($i = 0; $i < 1500; $i++) {
            $roles = [];
            foreach ([1, 2, 3, 4] as $id) {
                $enforce = $flag();
                $roles[$id] = ['enabled' => !$enforce && $flag(), 'scope' => $pick(['all', 'except_restricted']), 'enforce' => $enforce, 'enforce_ai' => $flag(), 'apply_always' => $flag()] + AccessRules::NO_ROLE;
            }
            $before = new AccessRules($pick(['off', 'preview', 'on']), $pick(['masked', 'same_as_admins']), $pick(['none', 'selected', 'all']), $flag(), $flag(), $roles, $flag() ? [1 => null] : []);
            $after = CallerPlan::make($before, $callers, [['caller' => $pick($callers), 'values' => 'masked', 'except_restricted' => false]], null);
            $say = json_encode([$before, $after]);
            foreach ([$before->mode, 'on'] as $mode) {
                [$was, $is] = [clone $before, clone $after];
                $was->mode = $is->mode = $mode;
                foreach ([Subject::admin(1), Subject::admin(1, true), Subject::admin(2), Subject::admin(2, true), ...array_merge(...array_map(static fn (int $id) => [Subject::role($id), Subject::role($id, true)], [1, 2, 3, 4, 9]))] as $who) {
                    foreach (['restricted', 'identity'] as $tier) {
                        $this->assertTrue(EffectiveValues::with($was)->getsReal($who, $tier) || !EffectiveValues::with($is)->getsReal($who, $tier), $mode . json_encode($who) . $say);
                    }
                }
            }
        }
    }

    /** Real values for a key are not real values for an AI client that gets the role of the key later. */
    public function testRealValuesForAKeyDoNotReachItsLaterAgents(): void
    {
        Settings::set(Settings::MODE, 'on');
        $this->patch(['agent|agent:9' => 'real']);
        $this->patch(['key|5' => 'real']);
        $this->forgetMemos();
        $this->assertTrue(EffectiveValues::live()->getsReal(Subject::role(2), 'restricted'));
        $this->assertFalse(EffectiveValues::live()->getsReal(Subject::role(2, true), 'restricted'));
        $this->assertTrue(EffectiveValues::live()->getsReal(Subject::role(3, true), 'restricted'));
    }

    public function testAdministratorsWithAGrant(): void
    {
        Settings::set(Settings::MODE, 'on');
        Settings::set(Settings::ADMINS_MODE, 'selected');
        $this->db()->table(Tables::ADMIN_GRANT)->insert(['admin_id' => 1, 'expires_at' => null]);
        $this->forgetMemos();
        $admins = self::byId((new CallersHandler())->get())['admins|admins'];
        $this->assertSame(['real', ['Alex Admin'], 'real'], [$admins['values'], array_column($admins['people_real'], 'name'), $admins['reads'][0]['columns'][0]['gets']], 'the only one there is');
        $this->db()->table('user')->insert(['id' => 3, 'name' => 'Sam Second', 'email' => 'sam@example.test', 'is_sys_admin' => true]);
        $admins = self::byId((new CallersHandler())->get())['admins|admins'];
        $this->assertSame(['masked', ['Alex Admin'], 'masked'], [$admins['values'], array_column($admins['people_real'], 'name'), $admins['reads'][0]['columns'][0]['gets']]);
        $this->assertSame('masked', self::values($this->patch(['admins|admins' => 'masked']))['admins|admins']);
        $this->actAs(1);
        $this->forgetMemos();
        $this->assertFalse(EffectiveValues::live()->getsReal(Subject::admin(1), 'identity'));
    }

    /** "*" and "_table/*" on one service add up, as they do for the calls themselves. */
    public function testWildcardsOfARoleAddUp(): void
    {
        $this->db()->table('role_service_access')->insert(['role_id' => 1, 'service_id' => 1, 'component' => '_table/*', 'verb_mask' => 2, 'requestor_mask' => 1]);
        $this->assertSame(['members', 'claims'], array_column(self::byId((new CallersHandler())->get())['key|4']['reads'], 'table'));
        $this->db()->table('role_service_access')->insert(['role_id' => 1, 'service_id' => 1, 'component' => '_table/claims', 'verb_mask' => 2, 'requestor_mask' => 1]);
        $this->assertSame(['members', 'claims'], array_column(self::byId((new CallersHandler())->get())['key|4']['reads'], 'table'), 'no list of claims, but a claim by its id');
        $this->db()->table('role_service_access')->where('role_id', 2)->delete();
        foreach (['_table/claims/', '_table/claims/*', '/_table/claims'] as $component) {
            $this->db()->table('role_service_access')->where('role_id', 2)->delete();
            $this->db()->table('role_service_access')->insert(['role_id' => 2, 'service_id' => 1, 'component' => $component, 'verb_mask' => 1, 'requestor_mask' => 1]);
            $this->assertSame(['claims'], array_column(self::byId((new CallersHandler())->get())['key|5']['reads'], 'table'), $component);
        }
    }

    /** Somebody else changed a setting while this request waited for its turn. */
    public function testAChangeWorksWithTheSettingsOfThatMoment(): void
    {
        $version = (new CallersHandler())->get()['version'];
        $this->db()->table(Tables::SETTING)->insert(['name' => 'mode', 'value' => '"on"', 'updated_at' => now()]);
        Cache::increment(\DreamFactory\Core\Masking\Support\PolicyVersion::CACHE_KEY);
        $this->assertSame('off', Settings::mode(), 'read at the start of the request');
        try {
            $this->patch(['key|5' => 'masked'], null, ['version' => $version]);
            $this->fail('accepted');
        } catch (ConflictResourceException $e) {
            $this->assertSame(CallersHandler::STALE_MESSAGE, $e->getMessage());
        }
        $state = $this->patch([], 'real');
        $this->assertSame('preview', Settings::mode());
        $this->assertEquals(self::all('masked'), self::values($state));
    }

    /** Whatever is set, a change does what it says, gives nobody else more, and can be taken back. */
    public function testEveryCombination(): void
    {
        mt_srand(7);
        $callers = CallerList::all(new \DreamFactory\Core\Masking\Callers\Reach());
        $pick = static fn (array $list) => $list[mt_rand(0, count($list) - 1)];
        $flag = static fn () => mt_rand(0, 2) === 0;
        $rank = ['masked' => 0, 'partly' => 1, 'mixed' => 1, 'real' => 2];
        $done = 0;
        for ($i = 0; $i < 3000; $i++) {
            $roles = [];
            foreach ([1, 2, 3, 4] as $id) {
                $enforce = $flag();
                $roles[$id] = ['enabled' => !$enforce && mt_rand(0, 1) === 1, 'scope' => $pick(['all', 'except_restricted']), 'enforce' => $enforce,
                    'enforce_ai' => $flag(), 'apply_always' => $flag()] + AccessRules::NO_ROLE;
            }
            $before = new AccessRules($pick(['off', 'preview', 'on']), $pick(['masked', 'same_as_admins']), $pick(['none', 'selected', 'all']), $flag(), $flag(), $roles, $flag() ? [1 => null] : []);
            $changes = [];
            foreach (range(1, mt_rand(1, 2)) as $_) {
                $changes[] = ['caller' => $pick($callers), 'values' => $pick(['masked', 'real']), 'except_restricted' => false];
            }
            $newKeys = $pick([null, 'masked', 'real']);
            try {
                $after = CallerPlan::make($before, $callers, $changes, $newKeys);
            } catch (BadRequestException) {
                continue;
            }
            $done++;
            $say = json_encode([$before, array_map(static fn ($c) => [$c['caller']['switch'], $c['values']], $changes), $newKeys, $after]);
            $named = [];
            foreach ($changes as $c) {
                $named[$c['caller']['switch']] = $c['values'];
                $this->assertSame($c['values'], CallerPlan::profile($after, $c['caller']['subject']), $say);
            }
            foreach ($callers as $caller) {
                if (isset($named[$caller['switch']])) {
                    continue;
                }
                $was = $rank[CallerPlan::profile($before, $caller['subject'])];
                $is = $rank[CallerPlan::profile($after, $caller['subject'])];
                $behind = substr($caller['switch'], 0, -3);
                $follows = $caller['subject']->ai && isset($named[$behind]);
                $this->assertTrue($follows ? $is <= $was : $is === $was, $caller['switch'] . ' ' . $say);
            }
            foreach ([1, 2, 3, 4] as $id) {
                $this->assertFalse($after->roles[$id]['enabled'] && $after->roles[$id]['enforce'], $say);
            }
            if ($newKeys !== null) {
                $this->assertSame($newKeys === 'real', EffectiveValues::with($after)->getsReal(Subject::role(99), 'quasi'), $say);
            }
        }
        $this->assertGreaterThan(1500, $done);
    }

    public function testWhatIsNotKnownCountsAsMasked(): void
    {
        $this->patch(['admins|admins' => 'masked', 'agent|agent:9' => 'masked']);
        $this->forgetMemos();
        $this->assertSame([3], Settings::maskedAlways()['enforce_ai']);
        Schema::rename(Tables::SETTING, 'away');
        \DreamFactory\Core\Masking\Support\PolicyVersion::bump();
        $this->forgetMemos();
        $this->assertTrue(Settings::adminsMasked(), 'the last one known');
        $this->assertSame([3], Settings::maskedAlways()['enforce_ai']);
        Cache::forget(Settings::LAST_ALWAYS_KEY);
        \DreamFactory\Core\Masking\Support\PolicyVersion::bump();
        $this->forgetMemos();
        $this->assertTrue(Settings::aiAdminsMasked());
        $this->assertNull(Settings::maskedAlways()['enforce_ai']);
    }

    public function testMcpServersHaveOneEntryPerWayOfSigningIn(): void
    {
        Schema::create('mcp_server_config', function ($t) {
            $t->unsignedInteger('service_id');
            $t->unsignedInteger('app_id')->nullable();
            $t->boolean('allow_api_key_auth')->default(false);
            $t->boolean('require_role_access')->default(false);
            $t->text('exposed_services')->nullable();
            $t->boolean('scope_tools')->nullable();
        });
        $this->db()->table('service')->insert(['id' => 30, 'name' => 'assistant', 'label' => 'Assistant tools', 'type' => 'mcp']);
        $this->db()->table('mcp_server_config')->insert(['service_id' => 30, 'app_id' => 4, 'allow_api_key_auth' => true, 'exposed_services' => '["claims"]']);
        $mcp = array_filter(self::byId((new CallersHandler())->get()), static fn (array $c) => str_starts_with($c['id'], 'mcp:'));
        $this->assertSame([
            'agent|mcp:30:key:4' => ['Assistant tools, key Dashboard', 'mcp_key', ['Rio Reader']],
            'agent|mcp:30:key:5' => ['Assistant tools, key Portal key', 'mcp_key', []],
            'agent|mcp:30:role:1' => ['Assistant tools, signed in as Analyst', 'mcp_person', ['Rio Reader']],
        ], array_map(static fn (array $c) => [$c['name'], $c['via'], $c['people']], $mcp));
        $reads = function (array $config): int {
            $this->db()->table('mcp_server_config')->update($config);

            return count(self::byId((new CallersHandler())->get())['agent|mcp:30:key:4']['reads']);
        };
        $this->assertGreaterThan(0, $reads(['exposed_services' => '["claims"]']));
        $this->assertSame(0, $reads(['exposed_services' => '[]']), 'without a list it offers nothing');
        $this->assertGreaterThan(0, $reads(['scope_tools' => false]), 'every API, as it was told');
        $this->db()->table('mcp_server_config')->update(['require_role_access' => true]);
        $this->db()->table('role_service_access')->insert(['role_id' => 2, 'service_id' => 30, 'component' => '*', 'verb_mask' => 1, 'requestor_mask' => 1]);
        $ids = array_column((new CallersHandler())->get()['callers'], 'id');
        $this->assertContains('mcp:30:key:5', $ids);
        $this->assertNotContains('mcp:30:key:4', $ids);
    }

    public function testTheReportSaysWhereEverybodyCanWriteAndDelete(): void
    {
        $server = function (array $config): void {
            $this->db()->table('mcp_server_config')->update($config);
        };
        Schema::create('mcp_server_config', function ($t) {
            $t->unsignedInteger('service_id');
            $t->unsignedInteger('app_id')->nullable();
            $t->boolean('allow_api_key_auth')->default(false);
            $t->boolean('require_role_access')->default(false);
            $t->boolean('allow_writes')->default(true);
            $t->text('exposed_services')->nullable();
        });
        $this->db()->table('service')->insert(['id' => 30, 'name' => 'assistant', 'label' => 'Assistant tools', 'type' => 'mcp']);
        $this->db()->table('mcp_server_config')->insert(['service_id' => 30, 'allow_api_key_auth' => true, 'exposed_services' => '["claims"]']);
        $access = $this->db()->table('role_service_access');
        // Reads and adds members; the row of a single claim decides about that alone.
        (clone $access)->where('role_id', 1)->update(['verb_mask' => 1 | 2]);
        $access->insert(['role_id' => 1, 'service_id' => 1, 'component' => '_table/claims/{id}', 'verb_mask' => 1 | 16, 'requestor_mask' => 1]);
        $changes = static function (): array {
            $out = [];
            foreach ((new Readers())->list(null, true) as $reader) {
                self::assertIsArray($reader['waiting']);
                self::assertSame([count($reader['changes']['write']), count($reader['changes']['delete'])],
                    [$reader['changes']['write_tables'], $reader['changes']['delete_tables']]);
                $out[$reader['way'] . '|' . $reader['name'] . '|' . $reader['via']] = [$reader['changes']['write'], $reader['changes']['delete']];
            }

            return $out;
        };
        $all = ['claims.members', 'claims.claims'];
        $by = $changes();
        $this->assertSame([$all, ['claims.claims']], $by['key|Dashboard|']);
        $this->assertSame([[], []], $by['key|Portal key|'], 'reads only');
        $this->assertSame([$all, ['claims.claims']], $by['agent|Assistant tools, key Dashboard|mcp_key']);
        $this->assertSame([$all, $all], $by['agent|AI signed in as an administrator|mcp_admin']);
        $this->assertSame([[$all, $all]], array_values(array_filter($by, static fn (string $k) => str_starts_with($k, 'admin|'), ARRAY_FILTER_USE_KEY)));

        $server(['allow_writes' => false]);
        $by = $changes();
        $this->assertSame([$all, ['claims.claims']], $by['key|Dashboard|'], 'the key itself still can');
        $this->assertSame([[], []], $by['agent|Assistant tools, key Dashboard|mcp_key']);
        $this->assertSame([[], []], $by['agent|AI signed in as an administrator|mcp_admin']);
        $server(['allow_writes' => true, 'exposed_services' => '["elsewhere"]']);
        $this->assertSame([[], []], $changes()['agent|AI signed in as an administrator|mcp_admin']);
        $this->assertArrayNotHasKey('changes', (new Readers())->list()[0], 'only where it is asked for');
    }

    /** The settings there were before `callers` mean for everybody what they meant, with and without the new columns. */
    public function testStoredSettingsKeepTheirMeaning(): void
    {
        $migration = require dirname(__DIR__, 3) . '/database/migrations/2026_12_27_000001_dm_callers.php';
        $roles = [
            1 => ['enabled' => true, 'scope' => 'all', 'enforce' => false], 2 => ['enabled' => true, 'scope' => 'except_restricted', 'enforce' => false],
            3 => ['enabled' => false, 'scope' => 'all', 'enforce' => true], 4 => ['enabled' => false, 'scope' => 'all', 'enforce' => false],
        ];
        $this->db()->table('role')->insert(['id' => 4, 'name' => 'Old']);
        $this->db()->table('user')->insert(['id' => 5, 'name' => 'Sam Second', 'email' => 'sam@example.test', 'is_sys_admin' => true]);
        foreach ($roles as $id => $row) {
            $this->db()->table(Tables::ROLE_ACCESS)->insert(['role_id' => $id] + $row);
        }
        $this->db()->table(Tables::ADMIN_GRANT)->insert([['admin_id' => 1, 'expires_at' => null], ['admin_id' => 5, 'expires_at' => '2020-01-01 00:00:00']]);
        foreach (['down', 'up'] as $step) {
            $migration->$step();
            foreach (Settings::MODES as $mode) {
                foreach (Settings::AI_MODES as $ai) {
                    foreach (Settings::ADMINS_MODES as $admins) {
                        Settings::set(Settings::MODE, $mode);
                        Settings::set(Settings::AI, $ai);
                        Settings::set(Settings::ADMINS_MODE, $admins);
                        $this->forgetMemos();
                        foreach ([false, true] as $isAi) {
                            $open = !$isAi || $ai === 'same_as_admins';
                            $expected = [[Subject::role(null, $isAi), $mode !== 'on', $mode !== 'on']];
                            foreach ([1, 2, 5] as $admin) {
                                $real = $mode !== 'on' || ($open && ($admins === 'all' || ($admins === 'selected' && $admin === 1)));
                                $expected[] = [Subject::admin($admin, $isAi), $real, $real];
                            }
                            foreach ($roles + [9 => ['enabled' => false, 'scope' => 'all', 'enforce' => false]] as $id => $r) {
                                $applies = $mode === 'on' || $r['enforce'];
                                $expected[] = [Subject::role($id, $isAi), !$applies || ($open && $r['enabled'] && $r['scope'] === 'all'), !$applies || ($open && $r['enabled'])];
                            }
                            foreach ($expected as [$who, $restricted, $identity]) {
                                $say = json_encode([$step, $mode, $ai, $admins, $who]);
                                foreach ([EffectiveValues::live(), EffectiveValues::with(AccessRules::stored())] as $values) {
                                    $this->assertSame($restricted, $values->getsReal($who, 'restricted'), $say);
                                    $this->assertSame($identity, $values->getsReal($who, 'identity'), $say);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    public function testBeforeTheMigrationNothingChanges(): void
    {
        $migration = require dirname(__DIR__, 3) . '/database/migrations/2026_12_27_000001_dm_callers.php';
        $migration->down();
        $this->forgetMemos();
        $this->assertEquals(self::all('real'), self::values((new CallersHandler())->get()));
        $this->assertSame('off', RoleEnforcement::mode());
        try {
            $this->patch(['key|5' => 'masked']);
            $this->fail('accepted');
        } catch (BadRequestException $e) {
            $this->assertStringContainsString('php artisan migrate', $e->getMessage());
        }
        $migration->up();
        $migration->up();
        $this->forgetMemos();
        $this->assertSame('masked', self::values($this->patch(['key|5' => 'masked']))['key|5']);
    }
}
