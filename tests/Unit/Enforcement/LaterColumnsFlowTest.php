<?php

declare(strict_types=1);

namespace DreamFactory\Core\Masking\Tests\Unit\Enforcement;

use DreamFactory\Core\Masking\Enforcement\InlineClassifier;
use DreamFactory\Core\Masking\Scanner\ColumnWriter;
use DreamFactory\Core\Masking\Scanner\Examples;
use DreamFactory\Core\Masking\Support\CallerColumns;
use DreamFactory\Core\Masking\Support\Settings;
use DreamFactory\Core\Masking\Support\Tables;
use DreamFactory\Core\Utility\ServiceResponse;

/** Calls that read a personal column no scan has seen, by callers whose other personal columns are all covered. */
final class LaterColumnsFlowTest extends EnforcementHarness
{
    use SetsCallerColumns {
        setUp as private setUpCallers;
    }

    private const ALL = ['customers.name' => ['masked'], 'customers.email' => ['masked'], 'customers.ssn' => ['masked'], 'cases.note' => ['masked'], 'cases.born' => ['masked']];

    protected function setUp(): void
    {
        $this->setUpCallers();
        Settings::set('mode', 'preview');
        $this->db()->table('role_service_access')->insert(array_map(static fn (int $role): array => ['role_id' => $role, 'service_id' => 10, 'component' => '*', 'verb_mask' => 1, 'requestor_mask' => 1], [1, 2]));
        $this->app->instance('df.service', $this->withTypes($this->app->make('df.service')));
        $this->changed();
    }

    /** The service manager, whose types are databases that Data Masking covers. */
    private function withTypes(object $manager): object
    {
        return new class ($manager) {
            public function __construct(private object $base)
            {
            }

            public function getServiceType($type): object
            {
                return new class {
                    public function getGroup(): string
                    {
                        return 'Database';
                    }

                    public function getConfigHandler(): string
                    {
                        return 'DreamFactory\\Core\\SqlDb\\Models\\MySqlDbConfig';
                    }
                };
            }

            public function __call($name, $arguments)
            {
                return $this->base->{$name}(...$arguments);
            }
        };
    }

    private function added(string $table = 'contacts'): void
    {
        $this->defineTable($table, [
            ['id', 'id', 'clear', null, null],
            ['phone', 'string', null, null, null],
            ['email', 'string', null, null, null],
            ['qty', 'integer', null, null, null],
        ]);
        $this->changed();
    }

    private function row(string $table = 'contacts'): array
    {
        $row = ['id' => 1, 'phone' => '415-555-0132', 'email' => 'jane@example.test', 'qty' => 3];

        return $this->tableFlow($this->request('GET'), new ServiceResponse(['resource' => [$row]]), $table)->getContent()['resource'][0];
    }

    public function testFromTheFirstCallOn(): void
    {
        $this->set('role:1', self::ALL);
        foreach (['preview', 'off'] as $n => $mode) {
            Settings::set('mode', $mode);
            $this->added("contacts$n");
            $this->asRole(1);
            $row = $this->row("contacts$n");
            $this->assertNotSame('415-555-0132', $row['phone'], $mode);
            $this->assertNotSame('jane@example.test', $row['email'], $mode);
            $this->assertSame([1, 3], [$row['id'], $row['qty']]);
            $this->assertSame($row, $this->row("contacts$n"), 'the second call as the first');
            $this->asRole(2);
            $this->assertSame('415-555-0132', $this->row("contacts$n")['phone'], 'somebody without columns of its own');
        }
    }

    public function testWhenSomebodyElseCallsFirst(): void
    {
        $this->set('role:1', self::ALL);
        $this->added();
        $this->asRole(2);
        $this->assertSame('jane@example.test', $this->row()['email']);
        $this->asRole(1);
        $this->assertNotSame('jane@example.test', $this->row()['email']);
    }

    public function testOneColumnAsStored(): void
    {
        $this->set('role:1', array_diff_key(self::ALL, ['cases.born' => 1]));
        $this->added();
        $this->asRole(1);
        $this->assertSame('jane@example.test', $this->row()['email']);
        $this->assertSame(4, $this->db()->table(Tables::COLUMN)->where('table_name', 'contacts')->count());
    }

    /** The scan that follows says the same, or takes back what was covered for the name only. */
    public function testTheSameAfterTheScan(): void
    {
        $this->set('role:1', self::ALL);
        $this->defineTable('contacts', [['id', 'id', 'clear', null, null], ['email', 'string', null, null, null], ['remark', 'string', null, null, null]]);
        $this->changed();
        $this->asRole(1);
        $read = fn (): array => $this->tableFlow($this->request('GET'), new ServiceResponse(['resource' => [['id' => 1, 'email' => 'jane@example.test', 'remark' => 'call 415-555-0132']]]), 'contacts')->getContent()['resource'][0];
        $first = $read();
        $this->assertNotSame(['jane@example.test', 'call 415-555-0132'], [$first['email'], $first['remark']]);

        $found = static fn (string $verdict, ?string $class, ?string $tier): array => ['db_type' => 'varchar', 'ordinal' => 1, 'fingerprint' => str_repeat('a', 64), 'raw' => null, 'df_type' => 'string', 'name_only' => false,
            'result' => ['verdict' => $verdict, 'class' => $class, 'tier' => $tier, 'score' => 80, 'source' => 'detected', 'detected_class' => $class, 'detected_score' => 80, 'evidence' => ['total' => 80, 'lines' => [], 'shapes' => []]]];
        (new ColumnWriter(new Examples()))->write(10, 'contacts', ['id' => $found('clear', null, null), 'email' => $found('masked', 'email', 'identity'), 'remark' => $found('clear', null, null)], 'v1');
        $this->changed();
        $this->asRole(1);
        $second = $read();
        $this->assertSame([$first['email'], 'call 415-555-0132'], [$second['email'], $second['remark']]);
        $this->assertSame(['email'], $this->db()->table(Tables::CALLER_COLUMN)->where('table_name', 'contacts')->pluck('column_name')->all(), 'nothing is left of the other');
    }

    public function testAnAiSession(): void
    {
        Settings::set(Settings::AI, 'same_as_admins');
        $this->set('role:1', self::ALL);
        $this->added();
        $this->asAiSession('/api/v2/crm/_table/contacts');
        $this->asRole(1);
        $this->assertNotSame('jane@example.test', $this->row()['email']);
    }

    /** A request that comes second finds the columns there, and what follows from them too. */
    public function testAnotherRequestStoredItFirst(): void
    {
        $this->set('role:1', self::ALL);
        $this->added();
        $this->asRole(1);
        $first = $this->row();
        $rows = [$this->db()->table(Tables::COLUMN)->count(), $this->db()->table(Tables::CALLER_COLUMN)->count(), $this->db()->table(Tables::ACTIVITY)->where('kind', 'access')->count()];
        $target = \DreamFactory\Core\Masking\Enforcement\TableTarget::resolve('crm', 'contacts');
        $this->assertNotNull(InlineClassifier::classifyUnknown($target, ['id' => true]));
        $this->assertSame($rows, [$this->db()->table(Tables::COLUMN)->count(), $this->db()->table(Tables::CALLER_COLUMN)->count(), $this->db()->table(Tables::ACTIVITY)->where('kind', 'access')->count()]);
        $this->assertSame($first, $this->row());
    }

    /** Nothing is known of the column as long as what follows from it is not stored. */
    public function testBothAreStoredOrNeither(): void
    {
        $this->set('role:1', self::ALL);
        $this->added();
        $this->asRole(1);
        $this->db()->getSchemaBuilder()->rename('role_service_access', 'away');
        try {
            $this->row();
            $this->fail('the call was answered');
        } catch (\PHPUnit\Framework\AssertionFailedError $e) {
            throw $e;
        } catch (\Throwable $e) {
            $this->assertNull($this->db()->table(Tables::COLUMN)->where('table_name', 'contacts')->where('column_name', 'email')->first());
        }
        $this->db()->getSchemaBuilder()->rename('away', 'role_service_access');
        $this->changed();
        $this->asRole(1);
        $this->assertNotSame('jane@example.test', $this->row()['email']);
    }

    public function testACallerWithoutColumnsCostsNoQueryMore(): void
    {
        $this->added();
        $this->asRole(2);
        $this->db()->enableQueryLog();
        $this->row();
        $asked = implode("\n", array_column($this->db()->getQueryLog(), 'query'));
        $this->assertStringNotContainsString('role_service_access', $asked);
        $this->assertStringNotContainsString('"via"', $asked);
        $this->db()->flushQueryLog();

        $this->set('role:1', self::ALL + ['contacts.phone' => ['masked'], 'contacts.email' => ['masked']]);
        $this->asRole(2);
        $this->row(); // fills the caches
        $this->db()->flushQueryLog();
        $this->row();
        $asked = implode("\n", array_column($this->db()->getQueryLog(), 'query'));
        $this->assertStringNotContainsString('dm_caller_column', $asked);
        $this->assertStringNotContainsString('role_service_access', $asked);
    }
}
