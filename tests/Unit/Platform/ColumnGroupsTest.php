<?php

namespace DreamFactory\Core\Masking\Tests\Unit\Platform;

use DreamFactory\Core\Masking\Resources\Handlers\ColumnHandler;
use DreamFactory\Core\Masking\Resources\Handlers\OverviewHandler;
use DreamFactory\Core\Masking\Support\ColumnGroups;
use DreamFactory\Core\Masking\Support\Tables;
use DreamFactory\Core\Masking\Tests\TestCase;

/** Where a column stands: one rule for the list of columns and for every count. */
final class ColumnGroupsTest extends TestCase
{
    use ActsAsCaller;
    use CallersOfAnInstance;

    public function testTheRule(): void
    {
        $same = [['code' => 'same_name']];
        foreach ([
            ['personal', ['masked', false, null, null, []]],
            ['decide', ['review', false, null, null, []]],
            ['decide', ['clear', false, null, 'no_values', []]],
            ['decide', ['clear', false, null, null, [['code' => 'linked']]]],
            ['nothing_found', ['clear', false, null, null, []]],
            ['not_personal', ['clear', true, 'a test account', null, $same]],
            ['not_personal', ['clear', true, null, 'no_values', [['code' => 'linked']]]],
            ['decide', ['clear', true, null, null, $same]],
        ] as $i => [$group, $of]) {
            $this->assertSame($group, ColumnGroups::of(...$of), "case $i");
        }
    }

    public function testTheCountsAreThoseOfTheList(): void
    {
        $column = static fn (string $name, array $more = []): array => $more + [
            'service_id' => 1, 'table_name' => 'visits', 'column_name' => $name, 'verdict' => 'clear', 'class' => null, 'tier' => null, 'score' => 0,
            'source' => 'detected', 'evidence' => null, 'db_type' => 'varchar(40)', 'ordinal' => 1, 'scanned_at' => '2026-01-01 00:00:00',
        ];
        $this->db()->table(Tables::COLUMN)->insert([
            $column('color'), $column('size'), $column('room', ['evidence' => json_encode(['total' => 0, 'unchecked' => 'no_values'])]),
            $column('email'), $column('note', ['source' => 'admin']), $column('owner', ['verdict' => 'review', 'class' => 'person_name', 'tier' => 'identity']),
        ]);
        $this->forgetMemos();
        $overview = (new OverviewHandler())->overview();
        $listed = array_count_values(array_column((new ColumnHandler())->columns('claims', null)['resource'], 'stands'));
        $this->assertEquals($listed, array_filter($overview['groups']));
        $this->assertSame([['service' => 'claims'] + $overview['groups']], $overview['groups_by_service']);
        $this->assertSame(array_sum($overview['counts']), array_sum($overview['groups']), 'every column is in one group');
        $this->assertSame([3, 1], [$overview['groups']['personal'], $overview['groups']['not_personal']]);
    }
}
