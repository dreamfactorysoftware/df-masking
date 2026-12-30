<?php

namespace DreamFactory\Core\Masking\Tests\Unit\Platform;

use DreamFactory\Core\Masking\Support\Tables;
use Illuminate\Support\Facades\Schema;

/** One database, three roles, two keys, two agents, a person and an administrator. */
trait CallersOfAnInstance
{
    protected function setUp(): void
    {
        parent::setUp();
        $this->bootHarness();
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
        $db = $this->db();
        $db->table('service')->insert(['id' => 1, 'name' => 'claims', 'label' => 'Claims', 'type' => 'sqlite']);
        $db->table('user')->insert([
            ['id' => 1, 'name' => 'Alex Admin', 'email' => 'alex@example.test', 'is_sys_admin' => true],
            ['id' => 2, 'name' => 'Rio Reader', 'email' => 'rio@example.test', 'is_sys_admin' => false],
        ]);
        $db->table('role')->insert([['id' => 1, 'name' => 'Analyst'], ['id' => 2, 'name' => 'Portal'], ['id' => 3, 'name' => 'Assistant']]);
        $db->table('role_service_access')->insert([
            ['role_id' => 1, 'service_id' => 1, 'component' => '*', 'verb_mask' => 1, 'requestor_mask' => 1],
            ['role_id' => 2, 'service_id' => 1, 'component' => '_table/members', 'verb_mask' => 1, 'requestor_mask' => 1],
            ['role_id' => 3, 'service_id' => 1, 'component' => '*', 'verb_mask' => 1, 'requestor_mask' => 1],
        ]);
        $db->table('app')->insert([
            ['id' => 4, 'name' => 'Dashboard', 'role_id' => 1, 'is_active' => true],
            ['id' => 5, 'name' => 'Portal key', 'role_id' => 2, 'is_active' => true],
            ['id' => 6, 'name' => 'agent:9', 'role_id' => 3, 'is_active' => true],
            ['id' => 7, 'name' => 'agent:8', 'role_id' => 1, 'is_active' => true],
            ['id' => 8, 'name' => 'admin', 'role_id' => null, 'is_active' => true],
        ]);
        $db->table('user_to_app_to_role')->insert(['user_id' => 2, 'app_id' => 4, 'role_id' => 1]);
        Schema::create('agents', function ($t) {
            $t->increments('id');
            $t->string('name');
            $t->unsignedInteger('owner_id')->nullable();
            $t->boolean('is_active')->default(true);
        });
        $db->table('agents')->insert([['id' => 9, 'name' => 'Claims assistant', 'owner_id' => 1], ['id' => 8, 'name' => 'Night report', 'owner_id' => 2]]);
        $column = static fn (string $table, string $name, string $class, string $tier, int $n, string $type = 'varchar(40)') => [
            'service_id' => 1, 'table_name' => $table, 'column_name' => $name, 'verdict' => 'masked', 'class' => $class, 'tier' => $tier,
            'score' => 90, 'source' => 'detected', 'db_type' => $type, 'ordinal' => $n, 'scanned_at' => '2026-01-01 00:00:00',
        ];
        $db->table(Tables::COLUMN)->insert([
            $column('claims', 'member_id', 'special_category', 'restricted', 1, 'int'),
            $column('members', 'email', 'email', 'identity', 1),
            $column('members', 'ssn', 'national_id', 'restricted', 2),
        ]);
        $db->table(Tables::SCAN)->insert(['status' => 'done', 'columns_done' => 5, 'finished_at' => now()]);
        $this->actAs(1);
        $this->forgetMemos();
    }

    private static function byId(array $state): array
    {
        $out = [];
        foreach ($state['callers'] as $c) {
            $out[$c['kind'] . '|' . $c['id']] = $c;
        }

        return $out;
    }
}
