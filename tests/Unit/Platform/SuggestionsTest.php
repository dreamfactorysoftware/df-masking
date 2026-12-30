<?php

namespace DreamFactory\Core\Masking\Tests\Unit\Platform;

use DreamFactory\Core\Masking\Resources\Handlers\ColumnHandler;
use DreamFactory\Core\Masking\Support\Suggestions;
use DreamFactory\Core\Masking\Support\Tables;
use DreamFactory\Core\Masking\Tests\TestCase;

/** `suggestions` of a column: a second look, with its reason. */
final class SuggestionsTest extends TestCase
{
    use ActsAsCaller;
    use CallersOfAnInstance;

    private function column(string $table, string $name, string $type, array $more = []): void
    {
        $this->db()->table(Tables::COLUMN)->insert($more + [
            'service_id' => 1, 'table_name' => $table, 'column_name' => $name, 'verdict' => 'clear', 'class' => null, 'tier' => null,
            'score' => 0, 'source' => 'detected', 'db_type' => $type, 'ordinal' => 9, 'scanned_at' => '2026-01-01 00:00:00',
        ]);
    }

    /** @return array<string,array> "table.column" => codes, of columns with any */
    private function found(): array
    {
        $out = [];
        foreach ((new ColumnHandler())->columns(null, null)['resource'] as $c) {
            if ($c['suggestions'] !== []) {
                $out[$c['table'] . '.' . $c['column']] = array_map(static fn (array $s) => $s['code'] . ($s['what'] === null ? '' : ':' . $s['what']), $c['suggestions']);
            }
        }
        ksort($out);
        $this->countedAlike();

        return $out;
    }

    /** Counting asks for the first reason only: the same one. */
    private function countedAlike(): void
    {
        $suggestions = new Suggestions(1);
        foreach ($this->db()->table(Tables::COLUMN)->where('service_id', 1)->pluck('id') as $id) {
            $of = $suggestions->of((int)$id)[0] ?? null;
            $this->assertSame($of === null ? null : ['code' => $of['code'], 'class' => $of['columns'][0]['class']], $suggestions->first((int)$id));
        }
    }

    public function testColumnsWorthASecondLook(): void
    {
        $this->assertSame([], $this->found());
        $this->column('members', 'full_name', 'varchar(80)', ['verdict' => 'masked', 'class' => 'person_name', 'tier' => 'identity']);
        $this->column('members', 'joined_on', 'date');
        $this->column('members', 'created_at', 'timestamp');
        $this->column('members', 'birthCity', 'varchar(40)');
        $this->column('members', 'card_no_ref_id', 'int', ['key_kind' => 'foreign', 'key_ref' => 'plans.plan_id']);
        $this->column('members', 'member_number_id', 'int');
        $this->column('members', 'tier', 'varchar(9)');
        $this->column('members', 'member_id', 'int', ['key_kind' => 'primary']);
        $this->column('plans', 'plan_id', 'int', ['key_kind' => 'primary']);
        $this->column('plans', 'city', 'varchar(40)');
        $this->column('claims', 'E-Mail', 'varchar(40)');

        $this->assertSame([
            'claims.E-Mail' => ['same_name'],
            'members.birthCity' => ['with_person:place'],
            'members.joined_on' => ['with_person:date'],
            'members.member_id' => ['linked'],
            'members.member_number_id' => ['with_person:id'],
        ], $this->found());

        $columns = array_column((new ColumnHandler())->columns('claims', null)['resource'], null, 'column');
        $this->assertSame([
            'code' => 'same_name', 'what' => null, 'text' => 'Has the same name as members.email, which is masked as Email',
            'columns' => [['table' => 'members', 'column' => 'email', 'verdict' => 'masked', 'class' => 'email']],
        ], $columns['E-Mail']['suggestions'][0]);
        $this->assertSame('A date in a table with the name of a person (full_name)', $columns['joined_on']['suggestions'][0]['text']);
        $this->assertSame(['clear', null], [$columns['joined_on']['verdict'], $columns['joined_on']['class']], 'a suggestion masks nothing');
    }

    public function testADecisionCounts(): void
    {
        $this->column('members', 'full_name', 'varchar(80)', ['verdict' => 'masked', 'class' => 'person_name', 'tier' => 'identity']);
        $this->column('members', 'joined_on', 'date');
        $this->column('claims', 'email', 'varchar(40)');
        (new ColumnHandler())->decideMany(['ids' => ['claims.members.joined_on', 'claims.claims.email'], 'class' => null]);
        $this->assertSame(['claims.email' => ['same_name']], $this->found(), 'judged in two ways, and nobody said why');
        $this->assertSame([], (new ColumnHandler())->decide('claims.claims.email', ['class' => null, 'reason' => 'A shared mailbox'])['suggestions']);
        $this->assertSame([], $this->found());
        $this->assertSame(['masked'], array_unique(array_column(array_filter((new ColumnHandler())->columns('claims', 'members')['resource'], static fn (array $c) => $c['column'] !== 'joined_on'), 'verdict')));
    }

    public function testNamesThatSayNothing(): void
    {
        $this->column('members', 'name', 'varchar(80)', ['verdict' => 'masked', 'class' => 'person_name', 'tier' => 'identity']);
        $this->column('plans', 'name', 'varchar(80)');
        $this->assertSame([], $this->found());
    }
}
