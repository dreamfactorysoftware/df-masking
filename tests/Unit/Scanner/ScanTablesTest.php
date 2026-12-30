<?php

namespace DreamFactory\Core\Masking\Tests\Unit\Scanner;

use DreamFactory\Core\Exceptions\BadRequestException;
use DreamFactory\Core\Exceptions\NotFoundException;
use DreamFactory\Core\Masking\Baselines\State;
use DreamFactory\Core\Masking\Resources\Handlers\ColumnHandler;
use DreamFactory\Core\Masking\Resources\Handlers\OverviewHandler;
use DreamFactory\Core\Masking\Scanner\ScanRunner;
use DreamFactory\Core\Masking\Support\Coverage;
use DreamFactory\Core\Masking\Support\PolicyVersion;
use DreamFactory\Core\Masking\Support\Settings;
use DreamFactory\Core\Masking\Support\Tables;
use Illuminate\Support\Facades\DB;
use PHPUnit\Framework\TestCase;

/** POST data_masking/scan {service, tables}: single tables, while somebody waits. */
final class ScanTablesTest extends TestCase
{
    private \PDO $pdo;
    private int $id;

    protected function setUp(): void
    {
        Harness::boot();
        $members = $visits = [];
        for ($i = 1; $i <= 40; $i++) {
            $members[] = ['id' => $i, 'email' => "person$i@example.test", 'plan' => 'P' . $i % 3];
            $visits[] = ['id' => $i, 'member_id' => $i, 'service_date' => '2026-01-' . sprintf('%02d', $i % 28 + 1), 'diagnosis_code' => 'E11.9', 'denial_code' => 'D' . $i % 4];
        }
        $this->pdo = Harness::sqlite([
            'CREATE TABLE members (id integer primary key, email varchar(80), plan varchar(10))',
            'CREATE TABLE visits (id integer primary key, member_id integer REFERENCES members(id), service_date date, diagnosis_code varchar(10), denial_code varchar(10))',
            'CREATE TABLE plans (id integer primary key, title varchar(20))',
        ], ['members' => $members, 'visits' => $visits]);
        $this->id = Harness::addService('claims', $this->pdo);
        Coverage::forget();
        PolicyVersion::bump();
    }

    private function scan(mixed $tables, ?string $service = 'claims'): array
    {
        return (new OverviewHandler())->startScan(array_filter(['service' => $service, 'tables' => $tables], static fn ($v) => $v !== null));
    }

    private function stored(): array
    {
        return DB::table(Tables::COLUMN)->orderBy('id')->get(['table_name', 'column_name', 'verdict', 'class', 'score', 'source', 'evidence', 'key_kind', 'key_ref'])->map(static fn ($r) => (array) $r)->all();
    }

    public function testOneTableHasTheResultOfAFullScan(): void
    {
        $answer = $this->scan(['visits']);
        $this->assertSame(['claims', true, [['table' => 'visits', 'status' => 'scanned']]], [$answer['service'], $answer['complete'], $answer['tables']]);
        $this->assertSame(['id', 'member_id', 'service_date', 'diagnosis_code', 'denial_code'], array_column($answer['resource'], 'column'));
        $alone = $this->stored();
        $this->assertSame(['visits'], array_values(array_unique(array_column($alone, 'table_name'))));

        DB::table(Tables::COLUMN)->delete();
        (new ScanRunner())->run('claims');
        $this->assertSame($alone, array_values(array_filter($this->stored(), static fn (array $r) => $r['table_name'] === 'visits')));
    }

    public function testNothingFollowsFromIt(): void
    {
        $this->scan(['members', 'plans']);
        $this->assertSame(0, DB::table(Tables::SCAN)->count());
        $this->assertFalse(Settings::has(Settings::FIRST_SCAN_AT));
        $this->assertSame('off', Settings::mode());
        $this->assertNull(array_column((new ColumnHandler())->tables()['resource'], 'scanned_at', 'service')['claims']);
        $this->assertSame(['Claims'], State::unscannedDatabases());
        $entry = DB::table(Tables::ACTIVITY)->orderByDesc('id')->first();
        $this->assertSame(['scan', 'Scanned 2 tables of Claims', 'claims'], [$entry->kind, $entry->text, $entry->target]);
    }

    public function testKnownTablesStayUntilTheyHaveANewColumn(): void
    {
        $this->scan(['members']);
        DB::table(Tables::COLUMN)->where('column_name', 'email')->update(['verdict' => 'clear', 'class' => null, 'tier' => null, 'source' => 'admin']);
        $before = [$this->stored(), DB::table(Tables::ACTIVITY)->count()];
        $answer = $this->scan(['members']);
        $this->assertSame('known', $answer['tables'][0]['status']);
        $this->assertTrue($answer['complete']);
        $this->assertSame($before, [$this->stored(), DB::table(Tables::ACTIVITY)->count()]);

        $this->pdo->exec('ALTER TABLE members ADD COLUMN phone varchar(20)');
        $answer = $this->scan(['members']);
        $this->assertSame('scanned', $answer['tables'][0]['status']);
        $of = array_column($answer['resource'], null, 'column');
        $this->assertSame(['clear', 'admin'], [$of['email']['verdict'], $of['email']['source']], 'a decision stays');
        $this->assertNotSame('clear', $of['phone']['verdict']);
    }

    public function testTheOtherTablesStay(): void
    {
        (new ScanRunner())->run('claims');
        $count = DB::table(Tables::COLUMN)->count();
        DB::table(Tables::COLUMN)->where('table_name', 'plans')->delete();
        $this->scan(['plans']);
        $this->assertSame($count, DB::table(Tables::COLUMN)->count());
    }

    /** What the server knows from names alone, before any scan, is looked at. */
    public function testColumnsKnownByNameAreLookedAt(): void
    {
        DB::table(Tables::COLUMN)->insert(array_map(fn (string $name) => ['service_id' => $this->id, 'table_name' => 'plans', 'column_name' => $name, 'verdict' => 'clear',
            'source' => 'detected', 'score' => 0, 'evidence' => '{"name_only":true,"lines":[]}'], ['id', 'title']));
        $this->assertSame('scanned', $this->scan(['plans'])['tables'][0]['status']);
        $this->assertSame('known', $this->scan(['plans'])['tables'][0]['status']);
    }

    public function testTablesLeftForLackOfTime(): void
    {
        $info = Coverage::byName('claims');
        $this->assertSame(['members' => 'left', 'plans' => 'left'], (new ScanRunner())->scanTables($info, ['members', 'plans'], -1));
        $this->assertSame([], $this->stored());
    }

    public function testWhatToSend(): void
    {
        foreach ([[], 'members', [''], [1], ['a' => 'members'], array_map(static fn (int $i) => "t$i", range(1, 51))] as $tables) {
            try {
                $this->scan($tables);
                $this->fail();
            } catch (BadRequestException) {
            }
        }
        try {
            $this->scan(['members'], null);
            $this->fail();
        } catch (BadRequestException) {
        }
        $this->expectException(NotFoundException::class);
        $this->expectExceptionMessage("'Claims' has no table 'nope'.");
        $this->scan(['nope']);
    }

    public function testEveryColumnSaysWhyInAFewWords(): void
    {
        $why = [];
        foreach ($this->scan(['visits', 'members'])['resource'] as $column) {
            $why[$column['table'] . '.' . $column['column']] = $column['why'];
        }
        $this->assertSame(['code' => 'date_of_service', 'text' => 'looks like a date of service', 'by' => 'name'], $why['visits.service_date']);
        $this->assertSame('health_id', $why['visits.member_id']['code']);
        $this->assertSame('health_code', $why['visits.denial_code']['code']);
        $this->assertSame(['code' => 'email', 'text' => 'looks like an email address', 'by' => 'both'], $why['members.email']);
        $this->assertNull($why['members.plan']);
    }
}
