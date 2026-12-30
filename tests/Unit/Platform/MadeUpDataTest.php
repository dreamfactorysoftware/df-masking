<?php

namespace DreamFactory\Core\Masking\Tests\Unit\Platform;

use DreamFactory\Core\Exceptions\ForbiddenException;
use DreamFactory\Core\Masking\Baselines\BaselineService;
use DreamFactory\Core\Masking\Resources\Handlers\ColumnHandler;
use DreamFactory\Core\Masking\Support\Coverage;
use DreamFactory\Core\Masking\Support\MadeUpData;
use DreamFactory\Core\Masking\Support\Settings;
use DreamFactory\Core\Masking\Support\Tables;
use DreamFactory\Core\Masking\Tests\TestCase;

/** What comes with made-up records is recorded as theirs, and decides nothing for the instance. */
final class MadeUpDataTest extends TestCase
{
    use ActsAsCaller;

    private int $sample;
    private int $crm;

    protected function setUp(): void
    {
        parent::setUp();
        $this->bootHarness();
        $this->db()->table('user')->insert([
            ['id' => 1, 'name' => 'Alex Admin', 'email' => 'k@example.com', 'is_sys_admin' => true],
            ['id' => 2, 'name' => 'Sam', 'email' => 's@example.com', 'is_sys_admin' => false],
        ]);
        $this->sample = (int)$this->db()->table('service')->insertGetId(['name' => 'sample_claims', 'type' => 'sqlite', 'is_active' => true]);
        $this->crm = (int)$this->db()->table('service')->insertGetId(['name' => 'crm', 'type' => 'sqlite', 'is_active' => true]);
        $this->app->instance('df.service', new class {
            public function getServiceType(string $type): object
            {
                return new class {
                    public function getGroup(): string
                    {
                        return 'Database';
                    }

                    public function getConfigHandler(): string
                    {
                        return 'DreamFactory\\Core\\SqlDb\\Models\\SqliteDbConfig';
                    }
                };
            }
        });
        Coverage::forget();
        $this->actAs(1);
    }

    private function column(int $service): void
    {
        $this->db()->table(Tables::COLUMN)->insert([
            'service_id' => $service, 'table_name' => 'claims', 'column_name' => 'plan', 'verdict' => 'review', 'source' => 'detected',
            'created_at' => now(), 'updated_at' => now(),
        ]);
    }

    public function testOnlySuchADatabaseIsOne(): void
    {
        $this->assertFalse(MadeUpData::mark($this->crm, 'crm', 'sqlite'));
        $this->assertFalse(MadeUpData::mark($this->crm, 'sample_claims_old', 'sqlite'));
        $this->assertFalse(MadeUpData::mark($this->crm, 'sample_claims', 'mysql'));
        $this->assertSame([], MadeUpData::ids());
        $this->assertTrue(MadeUpData::mark($this->sample, 'sample_claims', 'sqlite'));
        $this->assertTrue(MadeUpData::mark($this->crm, 'sample_claims_2', 'sqlite'));
        $this->assertSame([$this->sample, $this->crm], MadeUpData::ids());
        MadeUpData::forget($this->crm);
        $this->assertSame([$this->sample], MadeUpData::ids());
    }

    public function testItsScanSetsNothingForTheInstanceAndTheNextOneDoes(): void
    {
        MadeUpData::mark($this->sample, 'sample_claims', 'sqlite');
        $this->column($this->sample);
        $this->assertFalse(Settings::afterScanCompleted());
        $this->assertNull(Settings::get(Settings::FIRST_SCAN_AT));
        $this->assertSame('off', Settings::mode());
        $this->assertFalse(Settings::aiAdminsMasked());

        $this->column($this->crm);
        $this->assertTrue(Settings::afterScanCompleted());
        $this->assertTrue(Settings::aiAdminsMasked());
    }

    public function testItsDecisionsAreNotAPersons(): void
    {
        $this->column($this->sample);
        $this->column($this->crm);
        MadeUpData::mark($this->sample, 'sample_claims', 'sqlite');
        $decide = static fn (string $service): array => (new ColumnHandler())->decideMany(
            ['ids' => ["$service.claims.plan"], 'class' => null, 'reason' => 'Made-up data', 'made_by' => 'sample_data']
        );
        $by = fn (int $service): ?object => $this->db()->table(Tables::COLUMN)->where('service_id', $service)->first(['decided_by', 'decided_by_id']);

        $decide('sample_claims');
        $this->assertSame(['decided_by' => 'Sample data', 'decided_by_id' => null], (array)$by($this->sample));
        $row = $this->db()->table(Tables::ACTIVITY)->orderByDesc('id')->first();
        $this->assertSame(['Sample data', 1, 'sample_data'], [$row->actor, (int)$row->actor_id, json_decode($row->meta, true)['origin']]);

        // Elsewhere it is the decision of whoever sends it.
        $decide('crm');
        $this->assertSame('User 1', $by($this->crm)->decided_by);

        $made = static fn (): array => array_column((new ColumnHandler())->columns(null, null)['resource'], 'made_by', 'service');
        $this->assertSame(['sample_claims' => 'sample_data', 'crm' => null], array_replace(['sample_claims' => null, 'crm' => null], $made()));
        $report = BaselineService::report('hipaa')['masking'];
        $this->assertSame(['kept_masked' => 0, 'marked_not_sensitive' => 1, 'sample_data' => 1], $report['inventory']['admin_decisions']);
        $marked = $report['marked_not_sensitive'];
        $this->assertSame([1, 1, ['crm.claims.plan']], [$marked['total'], $marked['sample_data'], array_column($marked['entries'], 'column')]);

        // What a person decides there later is theirs.
        (new ColumnHandler())->decideMany(['ids' => ['sample_claims.claims.plan'], 'class' => null, 'reason' => 'Names of plans']);
        $this->assertNull($made()['sample_claims']);
    }

    public function testItTakesNoFewerRights(): void
    {
        $this->column($this->sample);
        MadeUpData::mark($this->sample, 'sample_claims', 'sqlite');
        $this->actAs(2, false);
        $this->expectException(ForbiddenException::class);
        (new ColumnHandler())->decideMany(['ids' => ['sample_claims.claims.plan'], 'class' => null, 'made_by' => 'sample_data']);
    }
}
