<?php

declare(strict_types=1);

namespace DreamFactory\Core\Masking\Tests\Unit\Enforcement;

use DreamFactory\Core\Masking\Support\CallerColumns;
use DreamFactory\Core\Masking\Support\PolicyVersion;
use DreamFactory\Core\Masking\Support\Tables;
use DreamFactory\Core\Masking\Tests\Unit\Platform\ActsAsCaller;
use DreamFactory\Core\Utility\ServiceResponse;

/** Two roles, and what one of them gets of single columns, as it is stored. */
trait SetsCallerColumns
{
    use ActsAsCaller;

    protected function setUp(): void
    {
        parent::setUp();
        $this->db()->table('role')->insert([['id' => 1, 'name' => 'support'], ['id' => 2, 'name' => 'billing']]);
        $schema = $this->defineTable('cases', [
            ['id', 'id', 'clear', null, null, ['is_primary_key' => true]],
            ['misc', 'string', 'clear', null, null],
            ['score', 'integer', 'clear', null, null],
            ['seen', 'date', 'clear', null, null],
            ['note', 'text', 'review', 'free_text_pii', 'free_text'],
            ['born', 'date', 'masked', 'date_of_birth', 'quasi'],
            ['open', 'string', 'clear', null, null],
        ]);
        $schema->addPrimaryKey('id');
        foreach (['id' => 'int', 'misc' => 'varchar(40)', 'score' => 'int', 'seen' => 'date', 'note' => 'text', 'born' => 'date', 'open' => 'varchar(9)'] as $name => $type) {
            $this->db()->table(Tables::COLUMN)->where('table_name', 'cases')->where('column_name', $name)
                ->update(['db_type' => $type] + ($name === 'id' ? ['key_kind' => 'primary'] : []));
        }
        PolicyVersion::bump();
        $this->forgetMemos();
    }

    /** @param array<string,array{0:string,1?:?string,2?:?string}> $columns "cases.misc" => gets, class, format */
    private function set(string $who, array $columns): void
    {
        $after = [];
        foreach ($columns as $name => $row) {
            [$table, $column] = explode('.', $name);
            $after[$who][CallerColumns::place(10, $table, $column)] = CallerColumns::row(...$row);
        }
        CallerColumns::store([], $after, 'test');
        $this->changed();
    }

    private function changed(): void
    {
        PolicyVersion::bump();
        $this->forgetMemos();
    }

    private function decide(string $column, array $values): void
    {
        $this->db()->table(Tables::COLUMN)->where('table_name', 'cases')->where('column_name', $column)->update($values);
        $this->changed();
    }

    private function asRole(int $id): void
    {
        $this->actAs(null, false, $id, 7);
    }

    private static function one(): array
    {
        return ['id' => 5, 'misc' => 'blue file', 'score' => 41, 'seen' => '2025-02-03', 'note' => 'plain words', 'born' => '1984-03-12', 'open' => 'yes'];
    }

    private function answer(array $params = [], ?array $record = null): ServiceResponse
    {
        return $this->tableFlow($this->request('GET', $params), new ServiceResponse(['resource' => [$record ?? self::one()]]), 'cases');
    }

    private function got(): array
    {
        return $this->answer()->getContent()['resource'][0];
    }
}
