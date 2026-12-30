<?php

declare(strict_types=1);

namespace DreamFactory\Core\Masking\Tests\Unit\Platform;

use DreamFactory\Core\Exceptions\BadRequestException;
use DreamFactory\Core\Masking\Resources\Handlers\ColumnHandler;
use DreamFactory\Core\Masking\Support\ColumnFormats;
use DreamFactory\Core\Masking\Support\Coverage;
use DreamFactory\Core\Masking\Support\Tables;
use DreamFactory\Core\Masking\Tests\TestCase;
use PHPUnit\Framework\Attributes\DataProvider;

/** The format of one column, and columns decided together. */
final class ColumnFormatTest extends TestCase
{
    use ActsAsCaller;

    protected function setUp(): void
    {
        parent::setUp();
        $this->bootHarness();
        $this->db()->table('user')->insert(['id' => 1, 'name' => 'Alex Admin', 'email' => 'k@example.com', 'is_sys_admin' => true]);
        $service = (int)$this->db()->table('service')->insertGetId(['name' => 'crm', 'type' => 'sqlite', 'is_active' => true]);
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
        foreach ([
            ['members', 'member_id', 'int', 'masked', 'national_id', 'primary', null],
            ['claims', 'memberId', 'int', 'clear', null, null, null],
            ['visits', 'patient', 'int', 'clear', null, 'foreign', 'members.member_id'],
            ['claims', 'service_date', 'date', 'masked', 'special_category', null, null],
            ['claims', 'paid_date', 'date', 'clear', null, null, null],
            ['claims', 'claim_id', 'int', 'clear', null, null, null],
        ] as $i => [$table, $column, $type, $verdict, $class, $kind, $ref]) {
            $this->db()->table(Tables::COLUMN)->insert([
                'service_id' => $service, 'table_name' => $table, 'column_name' => $column, 'db_type' => $type, 'ordinal' => $i,
                'verdict' => $verdict, 'class' => $class, 'tier' => $class ? 'restricted' : null, 'score' => 90, 'source' => 'detected',
                'key_kind' => $kind, 'key_ref' => $ref,
            ]);
        }
    }

    private function patch(string $id, array $payload): array
    {
        return (new ColumnHandler())->decide($id, $payload);
    }

    public function testADateShowsTheYearOrTheMonth(): void
    {
        $column = $this->patch('crm.claims.service_date', ['format' => 'year_month']);
        $this->assertSame(['year_month', 'year_month'], [$column['format'], $column['own_format']]);
        $this->assertSame('2024-03', $column['example']);
        $formats = array_column($column['formats'], null, 'format');
        $this->assertSame(['year', 'year_month', 'year_iso'], array_slice(array_keys($formats), 0, 3));
        $this->assertSame('date', $column['json_type']);
        $this->assertSame([['text', '2024-••-••'], ['year_month', '2024-03'], ['year', '2024']], array_map(
            static fn (string $f): array => [$formats[$f]['json_type'], $formats[$f]['json']],
            ['year', 'year_month', 'year_iso'],
        ));
        $this->assertSame(['paid_date'], array_column($column['dates'], 'column'));
        $this->assertNull($this->patch('crm.claims.service_date', ['format' => null])['own_format']);
    }

    public function testLinkedKeysAreDecidedTogether(): void
    {
        $column = $this->patch('crm.members.member_id', ['class' => 'national_id', 'linked' => true]);
        $this->assertSame('number', $column['format']);
        $this->assertEqualsCanonicalizing(['crm.claims.memberId', 'crm.visits.patient'], array_column($column['linked'], 'id'));
        $this->assertSame([['masked', 'number'], ['masked', 'number']], array_map(fn ($l) => [$l['verdict'], $l['format']], $column['linked']));
        $this->assertSame('clear', $this->db()->table(Tables::COLUMN)->where('column_name', 'claim_id')->value('verdict'));
    }

    public function testNumbersOfAPersonAreNoKeyByTheirName(): void
    {
        foreach (['national_id', 'NationalId', 'tax_id', 'passport_id'] as $name) {
            $this->assertSame('redact', ColumnFormats::current('national_id', $name, 'bigint'), $name);
            $this->assertSame('number', ColumnFormats::current('national_id', $name, 'bigint', 'primary'), $name);
        }
        $this->assertSame('number', ColumnFormats::current('national_id', 'member_id', 'bigint'));
    }

    public function testManyDatesAtOnceAllOrNone(): void
    {
        $ids = ['crm.claims.service_date', 'crm.claims.paid_date'];
        try {
            (new ColumnHandler())->decideMany(['ids' => $ids, 'format' => 'year']);
            $this->fail('paid_date has no class');
        } catch (BadRequestException $e) {
            $this->assertStringContainsString('crm.claims.paid_date', $e->getMessage());
        }
        $this->assertSame(0, $this->db()->table(Tables::COLUMN)->whereNotNull('mask_format')->count());
        $rows = (new ColumnHandler())->decideMany(['ids' => $ids, 'class' => 'special_category', 'format' => 'year'])['resource'];
        $this->assertSame(['year', 'year'], array_column($rows, 'format'));
    }

    public static function wrongProvider(): array
    {
        return [
            'a number for a date' => ['crm.claims.service_date', ['format' => 'number']],
            'a year for a key' => ['crm.members.member_id', ['format' => 'year']],
            'no text' => ['crm.claims.service_date', ['format' => 7]],
            'a format without masking' => ['crm.claims.service_date', ['class' => null, 'format' => 'year']],
            'linked is no flag' => ['crm.members.member_id', ['class' => 'national_id', 'format' => 'number', 'linked' => 'perhaps']],
        ];
    }

    #[DataProvider('wrongProvider')]
    public function testWrongRequestsChangeNothing(string $id, array $payload): void
    {
        $before = $this->db()->table(Tables::COLUMN)->get()->all();
        try {
            $this->patch($id, $payload);
            $this->fail('accepted');
        } catch (BadRequestException) {
            $this->assertEquals($before, $this->db()->table(Tables::COLUMN)->get()->all());
        }
    }

    public function testWhichColumnsAreKeys(): void
    {
        foreach (['id', 'member_id', 'memberId', 'MEMBER_ID', 'memberID'] as $name) {
            $this->assertTrue(ColumnFormats::isKeyName($name), $name);
        }
        foreach (['paid', 'VALID', 'grid', 'identity'] as $name) {
            $this->assertFalse(ColumnFormats::isKeyName($name), $name);
        }
        foreach (['int', 'int unsigned', 'INTEGER', 'bigint(20)', 'smallint', 'int4', 'decimal(19,0)', 'NUMBER(38)'] as $type) {
            $this->assertTrue(ColumnFormats::isNumericKey('member_id', $type), $type);
        }
        foreach (['tinyint', 'mediumint', 'decimal(10,2)', 'decimal(10)', 'varchar(20)', null] as $type) {
            $this->assertFalse(ColumnFormats::isNumericKey('member_id', $type), (string)$type);
        }
    }
}
