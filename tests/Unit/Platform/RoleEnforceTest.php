<?php

namespace DreamFactory\Core\Masking\Tests\Unit\Platform;

use DreamFactory\Core\Exceptions\BadRequestException;
use DreamFactory\Core\Exceptions\ConflictResourceException;
use DreamFactory\Core\Exceptions\ForbiddenException;
use DreamFactory\Core\Masking\Resources\Handlers\AccessHandler;
use DreamFactory\Core\Masking\Resources\Handlers\OverviewHandler;
use DreamFactory\Core\Masking\Support\Access;
use DreamFactory\Core\Masking\Support\Caller;
use DreamFactory\Core\Masking\Support\PolicyVersion;
use DreamFactory\Core\Masking\Support\RoleEnforcement;
use DreamFactory\Core\Masking\Support\Settings;
use DreamFactory\Core\Masking\Support\Tables;
use DreamFactory\Core\Masking\Tests\TestCase;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Schema;
use PHPUnit\Framework\Attributes\DataProvider;

/** A role masked in every mode, and real-value access that came with turning masking on. */
final class RoleEnforceTest extends TestCase
{
    use ActsAsCaller;

    protected function setUp(): void
    {
        parent::setUp();
        $this->bootHarness();
        $this->db()->table('user')->insert([
            ['id' => 1, 'name' => 'Alex Admin', 'email' => 'alex@example.com', 'is_sys_admin' => true, 'is_active' => true],
        ]);
        $this->db()->table('role')->insert([['id' => 1, 'name' => 'support'], ['id' => 2, 'name' => 'billing']]);
        $this->actAs(1);
        $this->db()->table(Tables::SCAN)->insert(['status' => 'done', 'columns_done' => 5, 'finished_at' => now()]);
    }

    private function roles(array ...$roles): array
    {
        return array_column((new AccessHandler())->patch(['roles' => $roles])['roles'], null, 'role_id');
    }

    private function texts(): array
    {
        return $this->db()->table(Tables::ACTIVITY)->where('kind', 'access')->orderBy('id')->pluck('text')->all();
    }

    public function testTheModeOfACaller(): void
    {
        $this->assertTrue($this->roles(['role_id' => 1, 'enforce' => true])[1]['enforce']);
        $this->assertSame(['support is masked in every mode'], $this->texts());
        $this->actAs(null, false, 1);
        $this->assertSame('on', RoleEnforcement::mode());
        $this->actAs(null, false, 2);
        $this->assertSame('off', RoleEnforcement::mode());
        $this->actAs(1);
        $this->assertSame('off', RoleEnforcement::mode(), 'administrators have no role');
        $this->assertSame('off', Settings::mode(), 'the mode itself stays');
        $this->assertSame([1], Settings::enforcedRoles());
        $this->assertArrayNotHasKey('#enforced_roles', Settings::all());
        $this->assertFalse($this->roles(['role_id' => 1, 'enforce' => false])[1]['enforce']);
        $this->actAs(null, false, 1);
        $this->assertSame('off', RoleEnforcement::mode());
    }

    public function testAnyAdminMayMaskARoleOnlyTheSuperAdminMayEndIt(): void
    {
        if (!class_exists('DreamFactory\\Core\\Compliance\\Models\\AdminUser')) {
            $this->markTestSkipped('needs df-compliance');
        }
        $this->db()->table('user')->insert(['id' => 2, 'name' => 'Priya Shah', 'email' => 'priya@example.com', 'is_sys_admin' => true, 'is_active' => true]);
        $this->designateRootAdmin(2);
        $this->assertTrue($this->roles(['role_id' => 1, 'enforce' => true])[1]['enforce']);
        $this->expectException(ForbiddenException::class);
        $this->roles(['role_id' => 1, 'enforce' => false]);
    }

    public function testMaskedInEveryModeAndRealValuesExcludeEachOther(): void
    {
        $fails = function (array $role, string $part): void {
            try {
                $this->roles($role);
                $this->fail('expected 400');
            } catch (BadRequestException $e) {
                $this->assertStringContainsString($part, $e->getMessage());
            }
        };
        $fails(['role_id' => 1, 'enabled' => true, 'enforce' => true], 'enforce: false together with enabled: true');
        $this->roles(['role_id' => 1, 'enabled' => true, 'scope' => 'all']);
        $fails(['role_id' => 1, 'enforce' => true], 'Send enabled: false together with enforce: true.');
        $role = $this->roles(['role_id' => 1, 'enabled' => false, 'enforce' => true])[1];
        $this->assertSame([false, true], [$role['enabled'], $role['enforce']]);
        $fails(['role_id' => 1, 'enabled' => true], 'Send enforce: false together with enabled: true.');
        $role = $this->roles(['role_id' => 1, 'enabled' => true, 'enforce' => false])[1];
        $this->assertSame([true, false], [$role['enabled'], $role['enforce']]);
        $fails(['role_id' => 1, 'enforce' => 'maybe'], 'Invalid enforce flag for role 1.');

        // Both in the table (written by hand): masked.
        $this->db()->table(Tables::ROLE_ACCESS)->where('role_id', 1)->update(['enforce' => true]);
        PolicyVersion::bump();
        $this->assertFalse(Access::roleSeesTier(1, 'identity'));
    }

    public function testAnAdministratorWithTheKeyOfSuchARoleIsAnAdministrator(): void
    {
        $this->roles(['role_id' => 1, 'enforce' => true]);
        $this->actAs(1, true, 1);
        $this->app['session']->put('has_role', false); // the role is the key's, not the person's
        Caller::forget();
        $this->assertTrue(Caller::current()->isSysAdmin());
        $this->assertSame('off', RoleEnforcement::mode());
        $this->actAs(1, true, 1); // an administrator limited by a role of their own
        $this->assertSame('on', RoleEnforcement::mode());
    }

    #[DataProvider('noAnswers')]
    public function testAnEmptyFlagIsNoAnswer(mixed $value): void
    {
        $this->roles(['role_id' => 1, 'enforce' => true]);
        try {
            $this->roles(['role_id' => 1, 'enforce' => $value]);
            $this->fail('expected 400');
        } catch (BadRequestException $e) {
            $this->assertSame('Invalid enforce flag for role 1.', $e->getMessage());
        }
        $this->assertSame([1], Settings::enforcedRoles());
    }

    public static function noAnswers(): array
    {
        return ['null' => [null], 'empty' => [''], 'list' => [[]], 'number' => [2]];
    }

    public function testNeedsAFirstScan(): void
    {
        $this->db()->table(Tables::SCAN)->delete();
        $this->expectException(ConflictResourceException::class);
        $this->expectExceptionMessage('Scan your databases before masking a role.');
        $this->roles(['role_id' => 1, 'enforce' => true]);
    }

    public function testTheVersionCoversIt(): void
    {
        $before = AccessHandler::version();
        $this->roles(['role_id' => 1, 'enforce' => true]);
        $this->assertNotSame($before, AccessHandler::version());
        $this->expectException(ConflictResourceException::class);
        (new AccessHandler())->patch(['version' => $before, 'roles' => [['role_id' => 1, 'enforce' => false]]]);
    }

    public function testUnreadableRolesKeepTheLastKnownOnes(): void
    {
        $this->roles(['role_id' => 1, 'enforce' => true]);
        $this->assertSame([1], Settings::enforcedRoles());
        Schema::rename(Tables::ROLE_ACCESS, 'away'); // RoleEnforcement::stored() is known: the read fails
        PolicyVersion::bump();
        $this->assertSame([1], Settings::enforcedRoles());
        $this->assertSame('off', Settings::mode());
        Cache::forget(Settings::LAST_ENFORCED_KEY);
        PolicyVersion::bump();
        $this->assertNull(Settings::enforcedRoles());
        $this->assertTrue(RoleEnforcement::appliesTo(2), 'nothing known: every role');
    }

    public function testWithoutTheMigrationNothingChanges(): void
    {
        $migration = require dirname(__DIR__, 3) . '/database/migrations/2026_12_26_000001_dm_role_enforce.php';
        $migration->down();
        $migration->down();
        $this->forgetMemos();
        $this->actAs(1);
        $this->assertSame([], Settings::enforcedRoles());
        $this->assertTrue($this->roles(['role_id' => 1, 'enabled' => true])[1]['enabled']);
        $features = (new OverviewHandler())->overview()['features'];
        $this->assertNotContains('role_enforce', $features);
        try {
            $this->roles(['role_id' => 2, 'enforce' => true]);
            $this->fail('expected 400');
        } catch (BadRequestException $e) {
            $this->assertStringContainsString('php artisan migrate', $e->getMessage());
        }
        $migration->up();
        $migration->up();
        $this->assertTrue($this->roles(['role_id' => 2, 'enforce' => true])[2]['enforce']);
    }

    public function testExceptionsOfTurningOnGoWithIt(): void
    {
        $roles = $this->roles(
            ['role_id' => 1, 'enabled' => true, 'scope' => 'all', 'set_by_turn_on' => true],
            ['role_id' => 2, 'enabled' => true, 'scope' => 'all']
        );
        $this->assertSame([true, false], [$roles[1]['set_by_turn_on'], $roles[2]['set_by_turn_on']]);
        $overview = new OverviewHandler();
        $overview->setMode(['mode' => 'on']);
        try {
            $overview->setMode(['mode' => 'on', 'remove_exceptions' => true]);
            $this->fail('expected 400');
        } catch (BadRequestException $e) {
            $this->assertStringContainsString("'off' or 'preview'", $e->getMessage());
        }
        $overview->setMode(['mode' => 'preview', 'remove_exceptions' => true]);
        $roles = array_column((new AccessHandler())->get()['roles'], null, 'role_id');
        $this->assertSame([false, false], [$roles[1]['enabled'], $roles[1]['set_by_turn_on']]);
        $this->assertTrue($roles[2]['enabled'], 'given by hand: stays');
        $this->assertContains('support no longer sees real values (set when masking was turned on)', $this->texts());
        $this->assertSame('preview', Settings::mode());
    }

    public function testGoingBackLeavesTheAccessARoleHadBefore(): void
    {
        $this->roles(
            ['role_id' => 1, 'enabled' => true, 'scope' => 'except_restricted'],
            ['role_id' => 2, 'enabled' => true, 'scope' => 'all']
        );
        $marked = $this->roles(
            ['role_id' => 1, 'enabled' => true, 'scope' => 'all', 'set_by_turn_on' => true],
            ['role_id' => 2, 'enabled' => true, 'scope' => 'except_restricted', 'set_by_turn_on' => true]
        );
        $this->assertSame([true, false], [$marked[1]['set_by_turn_on'], $marked[2]['set_by_turn_on']], 'less access is no exception');
        $this->assertArrayNotHasKey('scope_before', $marked[1]);
        (new OverviewHandler())->setMode(['mode' => 'preview', 'remove_exceptions' => true]);
        foreach (array_column((new AccessHandler())->get()['roles'], null, 'role_id') as $role) {
            $this->assertSame([true, 'except_restricted', false], [$role['enabled'], $role['scope'], $role['set_by_turn_on']]);
        }
        $this->assertContains('support is masked again for restricted classes (set when masking was turned on)', $this->texts());
    }

    public function testChangingAnExceptionByHandMakesItOnesOwn(): void
    {
        $this->roles(['role_id' => 1, 'enabled' => true, 'scope' => 'all', 'set_by_turn_on' => true]);
        $this->assertTrue($this->roles(['role_id' => 1, 'enabled' => true, 'scope' => 'all'])[1]['set_by_turn_on'], 'sent back unchanged');
        $this->assertFalse($this->roles(['role_id' => 1, 'scope' => 'except_restricted'])[1]['set_by_turn_on']);
        $this->assertFalse($this->roles(['role_id' => 1, 'set_by_turn_on' => true])[1]['set_by_turn_on'], 'it was there before');
    }
}
