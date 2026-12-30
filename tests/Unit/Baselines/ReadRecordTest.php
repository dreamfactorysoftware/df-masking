<?php

namespace DreamFactory\Core\Masking\Tests\Unit\Baselines;

use DreamFactory\Core\Masking\Baselines\ReadRecord;
use DreamFactory\Core\Masking\Baselines\RequestLog;
use DreamFactory\Core\Masking\Support\Coverage;
use DreamFactory\Core\Masking\Support\Tables;
use DreamFactory\Core\Masking\Tests\TestCase;
use Illuminate\Support\Facades\Schema;

/** The numbers of the evidence report about reads, from DreamFactory's request log (df-agents). */
final class ReadRecordTest extends TestCase
{
    private const NOW = 1_790_000_000;

    private function install(bool $notes = true): void
    {
        $this->bootHarness();
        Schema::create(RequestLog::TABLE, function ($t) use ($notes) {
            $t->bigIncrements('id');
            $t->unsignedInteger('user_id')->nullable();
            $t->string('service_name');
            $t->string('resource')->nullable();
            $t->string('table_name')->nullable();
            $t->string('verb')->default('GET');
            $t->unsignedSmallInteger('status_code')->default(200);
            $t->timestamp('occurred_at')->nullable();
            if ($notes) {
                $t->unsignedTinyInteger('personal')->nullable();
            }
        });
        $this->app->instance('router', new class {
            public function getMiddlewareGroups(): array
            {
                return ['df.api' => ['df.activity_ledger']];
            }
        });
        $this->app->instance('df.service', new class {
            public function getServiceType(string $type): object
            {
                return new class ($type) {
                    public function __construct(private string $type)
                    {
                    }

                    public function getGroup(): string
                    {
                        return 'Database';
                    }

                    public function getConfigHandler(): string
                    {
                        return $this->type === 'mongodb' ? \stdClass::class : 'DreamFactory\\Core\\SqlDb\\Models\\SqliteDbConfig';
                    }
                };
            }
        });
        $this->db()->table('service')->insert([['id' => 1, 'name' => 'crm', 'type' => 'sqlite'], ['id' => 2, 'name' => 'docs', 'type' => 'mongodb']]);
        $this->db()->table('user')->insert([['id' => 1, 'email' => 'a@example.test', 'is_sys_admin' => true], ['id' => 2, 'email' => 'b@example.test', 'is_sys_admin' => false]]);
        $this->db()->table(Tables::COLUMN)->insert(['service_id' => 1, 'table_name' => 'people', 'column_name' => 'email', 'verdict' => 'masked', 'score' => 90, 'source' => 'detected', 'scanned_at' => '2026-01-01 00:00:00']);
        Coverage::forget();
    }

    private function call(int $secondsAgo, ?int $personal, array $more = []): void
    {
        $table = $more['table_name'] ?? 'people';
        $this->db()->table(RequestLog::TABLE)->insert($more + ['service_name' => 'crm', 'resource' => "_table/$table", 'table_name' => $table,
            'occurred_at' => gmdate('Y-m-d H:i:s', self::NOW - $secondsAgo)] + ($personal === null ? [] : ['personal' => $personal]));
    }

    public function testWithoutALogNothingIsKnown(): void
    {
        $this->bootHarness();
        $r = ReadRecord::capture(self::NOW);
        $this->assertSame([null, null, null, null, 'no_log', null], [$r['real'], $r['masked'], $r['by_admins'], $r['not_known'], $r['not_known_reason'], $r['since']]);
        $this->assertSame([30, '2026-08-22T14:13:20Z'], [$r['days'], $r['from']]);
    }

    public function testCallsAreCountedAsTheLogsOwnFilterListsThem(): void
    {
        $this->install();
        $this->call(40 * 86400, 2); // too old
        $this->call(900, 0);
        $this->call(800, 1, ['user_id' => 1]);
        $this->call(700, 2, ['user_id' => 1]);
        $this->call(600, 2, ['user_id' => 2]);
        $this->call(500, 3);
        $this->call(400, 2, ['verb' => 'POST']);
        $r = ReadRecord::capture(self::NOW);
        $this->assertSame(['real' => 4, 'masked' => 2, 'by_admins' => 1, 'not_known' => 0, 'not_known_reason' => null, 'not_known_reasons' => []], array_slice($r, 0, 6));
        $this->assertSame('2026-08-12T14:13:20Z', $r['since']);
    }

    public function testTestCallsAreCountedApart(): void
    {
        $this->install();
        $this->call(900, 2);
        $this->assertNull(ReadRecord::capture(self::NOW)['tests'], 'the log does not tell');
        Schema::table(RequestLog::TABLE, fn ($t) => $t->boolean('console')->default(false));
        $this->call(800, 2, ['console' => true]);
        $this->call(700, 1, ['console' => true]);
        $r = ReadRecord::capture(self::NOW);
        $this->assertSame([2, 1, ['real' => 1, 'masked' => 1]], [$r['real'], $r['masked'], $r['tests']]);
        $this->assertSame([
            ['code' => 'real', 'count' => 2, 'tests' => 1],
            ['code' => 'masked', 'count' => 1, 'tests' => 1],
            ['code' => 'not_known', 'count' => 0, 'tests' => 0],
        ], $r['rows']);
    }

    public function testReadsThatAreNotKnownSayWhy(): void
    {
        $this->install();
        $this->call(1000, null);
        $this->call(990, null);
        $this->call(980, null);
        // No reads of records that went well: not counted.
        $this->call(970, null, ['resource' => '_schema/people']);
        $this->call(970, null, ['verb' => 'DELETE']);
        $this->call(970, null, ['status_code' => 401]);
        $this->call(970, null, ['resource' => '_table', 'table_name' => null]);
        $this->call(900, 0);
        $this->call(800, null, ['table_name' => 'new_table']);
        $this->call(790, null, ['table_name' => 'new_table']);
        $this->call(700, null, ['service_name' => 'docs']);
        $this->call(600, null, ['resource' => '_proc/totals', 'table_name' => null, 'verb' => 'POST']);
        $r = ReadRecord::capture(self::NOW);
        $this->assertSame([7, 'before_recording'], [$r['not_known'], $r['not_known_reason']]);
        $this->assertEquals(['before_recording' => 3, 'not_scanned' => 2, 'not_covered' => 1, 'other' => 1], array_column($r['not_known_reasons'], 'count', 'reason'));
        $this->assertSame([0, 0, '2026-09-21T13:58:20Z'], [$r['real'], $r['masked'], $r['since']]);
        $this->assertSame([
            ['service' => 'crm', 'table' => 'people', 'reason' => 'before_recording', 'count' => 3, 'gone' => false],
            ['service' => 'crm', 'table' => 'new_table', 'reason' => 'not_scanned', 'count' => 2, 'gone' => false],
            ['service' => 'crm', 'table' => null, 'reason' => 'other', 'count' => 1, 'gone' => false],
            ['service' => 'docs', 'table' => 'people', 'reason' => 'not_covered', 'count' => 1, 'gone' => false],
        ], $r['not_known_by']);
        $this->assertSame(1, ReadRecord::capture(self::NOW, 'docs')['not_known']);
    }

    public function testALogThatDoesNotNoteFields(): void
    {
        $this->install(false);
        $this->call(100, null);
        $r = ReadRecord::capture(self::NOW);
        $this->assertSame([null, null, null, 1, 'before_recording', null], [$r['real'], $r['masked'], $r['by_admins'], $r['not_known'], $r['not_known_reason'], $r['since']]);
    }

    public function testALogThatCannotBeRead(): void
    {
        $this->install();
        Schema::drop('user');
        $r = ReadRecord::capture(self::NOW);
        $this->assertSame([null, 'unreadable'], [$r['not_known'], $r['not_known_reason']]);
    }
}
