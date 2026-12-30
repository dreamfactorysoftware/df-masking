<?php

declare(strict_types=1);

namespace DreamFactory\Core\Masking\Tests\Unit\Enforcement;

use DreamFactory\Core\Exceptions\BadRequestException;
use DreamFactory\Core\Masking\Masking\Masker;
use DreamFactory\Core\Masking\Support\PolicyVersion;
use DreamFactory\Core\Masking\Support\Tables;
use DreamFactory\Core\Utility\ServiceResponse;
use PHPUnit\Framework\Attributes\DataProvider;

/** Dates that come as "1984-03" or "1984" (ISO 8601): in answers, sent back, in filters, order and group. */
final class DatesProgramsReadTest extends EnforcementHarness
{
    protected function setUp(): void
    {
        parent::setUp();
        $type = ['db_type' => 'date'];
        $this->defineTable('members', [
            ['id', 'id', 'clear', null, null], ['state', 'string', 'clear', null, null],
            ['born', 'date', 'masked', 'date_of_birth', 'identity', $type], ['seen', 'date', 'masked', 'special_category', 'restricted', $type],
        ]);
        $this->db()->table(Tables::COLUMN)->where('column_name', 'born')->update(['db_type' => 'date', 'mask_format' => 'year_month']);
        $this->db()->table(Tables::COLUMN)->where('column_name', 'seen')->update(['db_type' => 'date', 'mask_format' => 'year_iso']);
        PolicyVersion::bump();
    }

    public static function dates(): array
    {
        return [
            ['1984-03-14', '1984-03', '1984'], ['1984-03-14 10:20:30', '1984-03', '1984'], ['1984-03-14T10:20:30Z', '1984-03', '1984'], ['1984/3/14', '1984-03', '1984'],
            ['14-MAR-84', null, null], ['14-MAR-1984', '1984-03', '1984'], ['Mar 14 1984 12:00AM', '1984-03', '1984'], ['1899-12-31', '1899-12', '1899'],
            ['0000-00-00', null, null], ['1984-13-01', null, null], ['03/04/1984', null, null], ['soon', null, null],
        ];
    }

    #[DataProvider('dates')]
    public function testDatesAsDatabasesWriteThem(string $stored, ?string $month, ?string $year): void
    {
        $masker = app(Masker::class);
        $this->assertSame([$month ?? $masker::redacted(), $year ?? $masker::redacted()], [
            $masker->mask($stored, 'date_of_birth', 'year_month'), $masker->mask($stored, 'date_of_birth', 'year_iso'),
        ]);
        foreach (['year_month', 'year_iso'] as $format) {
            $this->assertTrue($masker->isMasked($masker->mask($stored, 'date_of_birth', $format), 'date_of_birth', $format));
            $this->assertFalse($masker->isMasked($stored, 'date_of_birth', $format), 'a date with a day is a new value');
        }
        $this->assertSame(1, preg_match('/^(\d{4})-\d\d$|•/u', $masker->mask($stored, 'date_of_birth', 'year_month')));
    }

    public function testWhatWasReadCanBeSentBack(): void
    {
        $row = $this->tableFlow($this->request('GET'), new ServiceResponse(['resource' => [['id' => 1, 'state' => 'IL', 'born' => '1984-03-14', 'seen' => '2024-05-02']]]), 'members')
            ->getContent()['resource'][0];
        $this->assertSame(['id' => 1, 'state' => 'IL', 'born' => '1984-03', 'seen' => '2024'], $row);

        foreach (['PATCH', 'PUT'] as $verb) {
            foreach ([$row, ['seen' => 2024] + $row] as $sent) {
                $request = $this->request($verb, [], ['resource' => [['state' => 'NY'] + $sent]]);
                $this->tableFlow($request, null, 'members');
                $this->assertEquals(['id' => 1, 'state' => 'NY'], $request->getPayloadData()['resource'][0], 'the stored dates stay');
            }
        }
        $request = $this->request('PATCH', [], ['resource' => [['id' => 1, 'born' => '1985-01-02']]]);
        $this->tableFlow($request, null, 'members');
        $this->assertSame('1985-01-02', $request->getPayloadData()['resource'][0]['born'], 'a new date is stored');

        $this->expectException(BadRequestException::class);
        $this->tableFlow($this->request('POST', [], ['resource' => [array_diff_key($row, ['id' => 1])]]), null, 'members');
    }

    public static function filters(): array
    {
        $none = '(id IS NULL) AND (id IS NOT NULL)';

        return [
            ["born = '1984-03-14'", "born = '1984-03-14'"], ["born in ('1984-03-14','1985-01-02')", "born in ('1984-03-14','1985-01-02')"], ['born is null', 'born is null'],
            ["born = '1984-03'", $none], ['born = 1984', $none], ["born != '1984-03'", $none], ["born in ('1984-03-14', '1984-03')", $none], ["born >= '1984-01-01'", $none],
            ["seen = '2024'", $none], ["seen = '2024-05-02'", $none], ["(state = 'IL') or (born = '1984-03')", "state = 'IL'"],
        ];
    }

    #[DataProvider('filters')]
    public function testFilters(string $filter, string $expected): void
    {
        $request = $this->request('GET', ['filter' => $filter]);
        $this->tableFlow($request, null, 'members');
        $this->assertSame(trim($expected, '()'), trim((string)$request->getParameter('filter'), '()'));
    }

    public function testAWriteWithAShownDateInItsFilterIsRefused(): void
    {
        $this->expectException(BadRequestException::class);
        $this->tableFlow($this->request('PATCH', ['filter' => "born = '1984-03'"], ['resource' => [['state' => 'NY']]]), null, 'members');
    }

    public function testNothingIsSortedOrGroupedByThem(): void
    {
        $request = $this->request('GET', ['order' => 'born desc, state', 'group' => 'state, seen']);
        $this->tableFlow($request, null, 'members');
        $this->assertSame(['state', 'state'], [trim((string)$request->getParameter('order')), trim((string)$request->getParameter('group'))]);
    }
}
