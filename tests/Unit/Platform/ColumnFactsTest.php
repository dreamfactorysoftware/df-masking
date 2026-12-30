<?php

namespace DreamFactory\Core\Masking\Tests\Unit\Platform;

use DreamFactory\Core\Masking\Resources\Handlers\ColumnHandler;
use DreamFactory\Core\Masking\Resources\Handlers\MaskHandler;
use DreamFactory\Core\Masking\Resources\Handlers\OverviewHandler;
use DreamFactory\Core\Masking\Resources\Handlers\UndoHandler;
use DreamFactory\Core\Masking\Support\ColumnFormats;
use DreamFactory\Core\Masking\Support\Tables;
use DreamFactory\Core\Masking\Tests\TestCase;

/** What a column says of its format, its group and the keys it belongs with. */
final class ColumnFactsTest extends TestCase
{
    use ActsAsCaller;
    use CallersOfAnInstance;

    private function column(string $id, bool $alone = true): array
    {
        $this->forgetMemos();
        [, $table] = explode('.', $id);

        return array_column((new ColumnHandler())->columns('claims', $alone ? $table : null)['resource'], null, 'id')[$id];
    }

    private static function chosen(array $column): array
    {
        return [$column['format_from'], $column['format_by'], $column['format_at'] !== null];
    }

    public function testWhoChoseTheFormat(): void
    {
        $id = 'claims.members.ssn';
        $this->assertSame(['default', null, false], self::chosen($this->column($id)));
        (new MaskHandler())->patch(['resource' => [['class' => 'national_id', 'format' => 'last4']]]);
        $this->assertSame(['class', 'User 1', true], self::chosen($this->column($id)));
        (new ColumnHandler())->decide($id, ['format' => 'redact']);
        $this->assertSame(['column', 'User 1', true], self::chosen($this->column($id)));
        $entry = (int)$this->db()->table(Tables::ACTIVITY)->max('id');
        $this->forgetMemos();
        (new UndoHandler())->undo((string)$entry);
        $this->assertSame(['class', 'User 1', true], self::chosen($this->column($id)));
        $this->assertNull($this->db()->table(Tables::COLUMN)->where('column_name', 'ssn')->value(ColumnFormats::BY));
    }

    public function testTheMigrationTakesItFromTheActivity(): void
    {
        (new ColumnHandler())->decide('claims.members.ssn', ['format' => 'last4']);
        $migration = require dirname(__DIR__, 3) . '/database/migrations/2026_12_28_000002_dm_format_chosen.php';
        $migration->down();
        $this->forgetMemos();
        $this->assertSame(['column', null, false], self::chosen($this->column('claims.members.ssn')));
        (new ColumnHandler())->decide('claims.members.email', ['format' => 'redact']);
        $this->db()->table(Tables::ACTIVITY)->orderByDesc('id')->limit(1)->delete(); // nothing tells of this one
        $migration->up();
        $migration->up();
        $this->assertSame(['column', 'User 1', true], self::chosen($this->column('claims.members.ssn')));
        $this->assertSame(['column', null, false], self::chosen($this->column('claims.members.email')));
    }

    public function testKeysThatNameTheSameRecordAreSaidInEveryList(): void
    {
        $this->db()->table(Tables::COLUMN)->insert([
            'service_id' => 1, 'table_name' => 'members', 'column_name' => 'member_id', 'verdict' => 'clear', 'class' => null, 'tier' => null,
            'score' => 0, 'source' => 'detected', 'db_type' => 'int', 'ordinal' => 3, 'scanned_at' => '2026-01-01 00:00:00', 'key_kind' => 'primary',
        ]);
        $alike = ['class' => 'special_category', 'with' => ['claims.claims.member_id'], 'decided' => false];
        $key = $this->column('claims.members.member_id');
        $claim = $this->column('claims.claims.member_id');
        $this->assertSame([$alike, $alike], array_map(static fn (array $c): array => array_diff_key($c['alike'], ['as_linked' => 1]), [$key, $this->column('claims.members.member_id', false)]));
        // What a masked caller gets of both, before one is made: the same number, for the same record.
        $this->assertSame(['format' => 'number', 'example' => $claim['example'], 'json_type' => 'number', 'json' => (int)$claim['example']], $key['alike']['as_linked']);
        $this->assertSame([['with' => ['claims.claims.member_id'], 'apart' => []], ['with' => ['claims.members.member_id'], 'apart' => []]], [$key['matches'], $claim['matches']]);
        $this->assertNull($this->column('claims.members.email')['matches']);
        $this->assertNull($this->column('claims.claims.member_id')['alike'], 'it is masked itself');
        (new ColumnHandler())->decide('claims.members.member_id', ['class' => null]);
        $this->assertTrue($this->column('claims.members.member_id')['alike']['decided']);
        (new ColumnHandler())->decide('claims.claims.member_id', ['class' => 'special_category', 'format' => 'redact']);
        $this->assertSame(['with' => [], 'apart' => ['claims.claims.member_id']], $this->column('claims.members.member_id')['matches'], 'a blank matches nothing');
    }

    public function testNumbersOfAGovernmentAreOneGroup(): void
    {
        $this->assertSame('government', $this->column('claims.members.ssn')['group']);
        (new ColumnHandler())->decide('claims.members.ssn', ['class' => 'tax_id']);
        $this->assertSame('government', $this->column('claims.members.ssn')['group']);
        $this->assertNull($this->column('claims.members.email')['group']);
        $groups = (new OverviewHandler())->overview()['class_groups'];
        $this->assertSame(['government', ['national_id', 'tax_id']], [$groups[0]['id'], $groups[0]['classes']]);
    }
}
