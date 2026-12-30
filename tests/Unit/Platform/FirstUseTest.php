<?php

namespace DreamFactory\Core\Masking\Tests\Unit\Platform;

use DreamFactory\Core\Enums\LicenseLevel;
use DreamFactory\Core\Masking\Callers\FirstDefaults;
use DreamFactory\Core\Masking\Resources\Handlers\CallersHandler;
use DreamFactory\Core\Masking\Resources\Handlers\OverviewHandler;
use DreamFactory\Core\Masking\Resources\Handlers\UndoHandler;
use DreamFactory\Core\Masking\Support\License;
use DreamFactory\Core\Masking\Support\MadeUpData;
use DreamFactory\Core\Masking\Support\Settings;
use DreamFactory\Core\Masking\Support\Tables;
use DreamFactory\Core\Masking\Tests\TestCase;
use DreamFactory\Core\Models\App;
use DreamFactory\Core\Models\Service;
use Illuminate\Events\Dispatcher;

/** What new keys get on an instance nothing calls yet: covered values, before anything was scanned. */
final class FirstUseTest extends TestCase
{
    use ActsAsCaller;

    protected function setUp(): void
    {
        parent::setUp();
        $this->bootHarness();
        $this->db()->table('user')->insert(['id' => 1, 'name' => 'Alex Admin', 'email' => 'alex@example.test', 'is_sys_admin' => true]);
        $this->db()->table('app')->insert(['id' => 1, 'name' => 'admin', 'role_id' => null, 'is_active' => true]);
        $this->actAs(1);
        $this->forgetMemos();
    }

    protected function tearDown(): void
    {
        License::resolveUsing(static fn () => LicenseLevel::GOLD);
        parent::tearDown();
    }

    private function newKeys(): string
    {
        $this->forgetMemos();

        return Settings::mode() === 'on' ? 'masked' : 'real';
    }

    public function testTheFirstLookSetsIt(): void
    {
        $this->assertSame('real', $this->newKeys());
        $overview = (new OverviewHandler())->overview();
        $this->assertSame(['masked', 'masked', false], [$overview['defaults']['new_keys'], $overview['defaults']['agent_as_admin'], $overview['defaults']['ask']]);
        $this->assertSame(['masked', true], [$this->newKeys(), Settings::aiAdminsMasked()]);
        $entries = $this->db()->table(Tables::ACTIVITY)->get()->all();
        $this->assertSame(['System', null, 'setup'], [$entries[0]->actor, $entries[0]->actor_id, json_decode($entries[0]->meta, true)['origin']]);
        $this->assertCount(1, $entries);
        $this->assertFalse(FirstDefaults::ensure(), 'once');

        (new UndoHandler())->undo((string)$entries[0]->id);
        $this->assertSame('real', $this->newKeys());
        (new CallersHandler())->get();
        $this->assertSame('real', $this->newKeys(), 'what a person chose stays');
    }

    /** With sample data first, and the scan of the first own database changes nothing of it. */
    public function testAlsoWithSampleData(): void
    {
        $sample = (int)$this->db()->table('service')->insertGetId(['name' => 'sample_claims', 'type' => 'sqlite', 'is_active' => true]);
        MadeUpData::mark($sample, 'sample_claims', 'sqlite');
        (new CallersHandler())->get();
        $this->assertSame('masked', $this->newKeys());
        $this->assertFalse(Settings::afterScanCompleted('Alex Admin', 1));
        $this->assertSame('masked', $this->newKeys());
    }

    public function testBeforeTheFirstKeyOrScript(): void
    {
        $events = new Dispatcher();
        FirstDefaults::register($events);
        $events->dispatch('eloquent.creating: ' . Service::class, [(new Service())->forceFill(['type' => 'sqlite'])]);
        $this->assertSame('real', $this->newKeys(), 'a database calls nothing');
        $events->dispatch('eloquent.creating: ' . App::class, [(new App())->forceFill(['role_id' => 3])]);
        $this->assertSame('masked', $this->newKeys());
    }

    /** @return array<string,array{0:string,1:array}> */
    public static function calling(): array
    {
        return [
            'a key with a role' => ['app', ['name' => 'dashboard', 'role_id' => 3, 'is_active' => true]],
            'an MCP server' => ['service', ['name' => 'helper', 'type' => 'mcp', 'is_active' => true]],
            'somebody with a role' => ['user_to_app_to_role', ['user_id' => 1, 'app_id' => 1, 'role_id' => 3]],
        ];
    }

    /** @dataProvider calling */
    public function testNotWhereSomethingCalls(string $table, array $row): void
    {
        $this->db()->table($table)->insert($row);
        (new OverviewHandler())->overview();
        (new CallersHandler())->get();
        $this->assertSame('real', $this->newKeys());
        $this->assertSame(0, $this->db()->table(Tables::ACTIVITY)->count());
        $this->assertSame(0, $this->db()->table(Tables::SETTING)->whereIn('name', [Settings::MODE, Settings::DEFAULTS_ANSWERED])->count());
    }

    public function testNotBelowGoldAndNotAfterAChoice(): void
    {
        License::resolveUsing(static fn () => LicenseLevel::SILVER);
        $this->assertFalse(FirstDefaults::ensure());
        License::resolveUsing(static fn () => LicenseLevel::GOLD);
        Settings::set(Settings::MODE, 'preview');
        $this->assertFalse(FirstDefaults::ensure());
        $this->assertSame('real', $this->newKeys());
    }

    /** What the first scan sets where keys are in use can be taken back. */
    public function testWhatTheFirstScanSetsIsTakenBack(): void
    {
        $this->db()->table('app')->insert(['name' => 'dashboard', 'role_id' => 3, 'is_active' => true]);
        $this->assertTrue(Settings::afterScanCompleted('Alex Admin', 1));
        $this->assertSame('preview', Settings::mode());
        $entry = $this->db()->table(Tables::ACTIVITY)->where('kind', 'mode')->first();
        $this->assertTrue((new UndoHandler())->possible([$entry])[(int)$entry->id]['possible']);
        (new UndoHandler())->undo((string)$entry->id);
        $this->forgetMemos();
        $this->assertSame('off', Settings::mode());
    }
}
