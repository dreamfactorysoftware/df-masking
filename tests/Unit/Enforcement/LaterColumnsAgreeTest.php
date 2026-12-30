<?php

declare(strict_types=1);

namespace DreamFactory\Core\Masking\Tests\Unit\Enforcement;

use DreamFactory\Core\Masking\Callers\Gets;
use DreamFactory\Core\Masking\Callers\Reach;
use DreamFactory\Core\Masking\Drafts\Check;
use DreamFactory\Core\Masking\Resources\Handlers\CallersHandler;
use DreamFactory\Core\Masking\Resources\Handlers\ColumnHandler;
use DreamFactory\Core\Masking\Resources\Handlers\UndoHandler;
use DreamFactory\Core\Masking\Scanner\ColumnWriter;
use DreamFactory\Core\Masking\Scanner\Examples;
use DreamFactory\Core\Masking\Support\AccessRules;
use DreamFactory\Core\Masking\Support\CallerColumns;
use DreamFactory\Core\Masking\Support\Catalog;
use DreamFactory\Core\Masking\Support\Settings;
use DreamFactory\Core\Masking\Support\Subject;
use DreamFactory\Core\Masking\Support\Tables;
use DreamFactory\Core\Utility\ServiceResponse;
use Illuminate\Http\Request;
use PHPUnit\Framework\Attributes\DataProvider;

/**
 * What a call returns of a column that was added later, beside what the list of callers and the check of a draft say:
 * at the first call, after the scan, after it was taken back and after another scan.
 */
final class LaterColumnsAgreeTest extends EnforcementHarness
{
    use SetsCallerColumns {
        setUp as private setUpCallers;
    }

    private const ALL = ['customers.name' => ['masked'], 'customers.email' => ['masked'], 'customers.ssn' => ['masked'], 'cases.note' => ['masked'], 'cases.born' => ['masked']];
    private const RECORD = ['id' => 1, 'phone' => '415-555-0132', 'email' => 'jane@example.test', 'remark' => 'call 415-555-0132', 'qty' => 3];
    /** Everything covered; one as stored; nothing of its own; everything covered, with AI sessions of its own. */
    private const ROLES = [1, 2, 3, 4];

    protected function setUp(): void
    {
        $this->setUpCallers();
        Settings::set('mode', 'preview');
        Settings::set(Settings::AI, 'same_as_admins');
        $db = $this->db();
        $db->table('role')->insert([['id' => 3, 'name' => 'plain'], ['id' => 4, 'name' => 'agent']]);
        $db->table('role_service_access')->insert(array_map(static fn (int $role): array => ['role_id' => $role, 'service_id' => 10, 'component' => '*', 'verb_mask' => 1, 'requestor_mask' => 1], self::ROLES));
        $db->table('app')->insert(array_map(static fn (int $role): array => ['id' => 20 + $role, 'name' => "key $role", 'role_id' => $role, 'is_active' => true], self::ROLES));
        $db->table('user')->insert(['id' => 1, 'name' => 'Alex Admin', 'email' => 'alex@example.test', 'is_sys_admin' => true]);
        $this->app->instance('df.service', $this->withTypes($this->app->make('df.service')));
        $db->table(Tables::SCAN)->insert(['status' => 'done', 'columns_done' => 5, 'finished_at' => now()]);
        $this->set('role:1', self::ALL);
        $this->set('role:2', array_diff_key(self::ALL, ['cases.born' => 1]));
        $this->set('role:4', self::ALL);
    }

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
        $this->defineTable($table, [['id', 'id', 'clear', null, null], ...array_map(static fn (string $c): array => [$c, 'string', null, null, null], ['phone', 'email', 'remark']), ['qty', 'integer', null, null, null]]);
        $this->changed();
    }

    /** @param array<string,?string> $kinds column => class */
    private function scan(array $kinds, string $table = 'contacts'): void
    {
        $all = [];
        foreach ($kinds + ['id' => null, 'qty' => null] as $name => $class) {
            $verdict = $class === null ? 'clear' : 'masked';
            $all[$name] = ['db_type' => 'varchar(40)', 'ordinal' => 1, 'fingerprint' => str_repeat('a', 64), 'raw' => null, 'df_type' => 'string', 'name_only' => false,
                'result' => ['verdict' => $verdict, 'class' => $class, 'tier' => $class === null ? null : Catalog::tierOf($class), 'score' => 80, 'source' => 'detected', 'detected_class' => $class, 'detected_score' => 80,
                    'evidence' => ['total' => 80, 'lines' => [], 'shapes' => []]]];
        }
        (new ColumnWriter(new Examples()))->write(10, $table, $all, 'v1', true);
        $this->changed();
    }

    /** @return array<string,bool> column => whether a call of the role gets it as it is stored */
    private function call(int $role, string $table = 'contacts'): array
    {
        $this->asRole($role);
        $got = $this->tableFlow($this->request('GET'), new ServiceResponse(['resource' => [self::RECORD]]), $table)->getContent()['resource'][0];
        $out = [];
        foreach (self::RECORD as $name => $value) {
            $out[$name] = ($got[$name] ?? null) === $value;
        }

        return $out;
    }

    /** @return array<string,string> what the check of an unchanged draft says of later columns, by role */
    private function announced(): array
    {
        $this->actAs(1);
        $out = [];
        foreach (self::ROLES as $role) {
            $later = Check::of(['name' => 'x', 'rights' => [], 'data' => [], 'roles' => [['ref' => 'r1', 'id' => $role, 'name' => null]]], ['r1' => $role])['later'];
            $out[$role] = $later[0]['gets'] ?? null;
        }

        return $out;
    }

    /** Every way to ask says what the call returns. */
    private function assertAgree(string $when, string $table = 'contacts'): array
    {
        $calls = [];
        foreach (self::ROLES as $role) {
            $calls[$role] = $this->call($role, $table);
        }
        $this->actAs(1);
        $this->forgetMemos();
        $gets = new Gets(AccessRules::stored(), new Reach());
        $callers = array_column((new CallersHandler())->get()['callers'], null, 'id');
        foreach ($calls as $role => $columns) {
            $listed = array_column(array_column($callers[(string)(20 + $role)]['reads'], 'columns', 'table')[$table] ?? [], 'gets', 'name');
            foreach ($columns as $name => $real) {
                $at = "$when: role $role, $name";
                $this->assertSame($real, $gets->form(Subject::role($role), CallerColumns::place(10, $table, $name)) === Gets::REAL, "$at, as worked out");
                if (isset($listed[$name])) {
                    $this->assertSame($real, $listed[$name] === 'real', "$at, in the list of callers");
                }
            }
        }

        return $calls;
    }

    /** @return array<string,array{0:string}> */
    public static function modes(): array
    {
        return ['off' => ['off'], 'preview' => ['preview'], 'on' => ['on']];
    }

    #[DataProvider('modes')]
    public function testCallsListsAndDraftsAgree(string $mode): void
    {
        Settings::set(Settings::MODE, $mode);
        if ($mode === 'on') { // real in general, as the callers are in the other modes
            $this->db()->table(Tables::ROLE_ACCESS)->insert(array_map(static fn (int $role): array => ['role_id' => $role, 'enabled' => true, 'scope' => 'all'], self::ROLES));
        }
        $this->changed();
        $said = $this->announced();
        $this->assertSame([1 => 'covered', 2 => 'real', 3 => 'real', 4 => 'covered'], $said);
        $this->added();
        $first = $this->assertAgree('first call');
        foreach (self::ROLES as $role) {
            $this->assertSame([$said[$role] === 'real', $said[$role] === 'real', true], [$first[$role]['phone'], $first[$role]['email'], $first[$role]['qty']], "role $role gets what was announced");
        }

        $this->scan(['phone' => 'phone', 'email' => 'email', 'remark' => null]);
        $second = $this->assertAgree('after the scan');
        foreach (self::ROLES as $role) {
            $this->assertSame([$first[$role]['phone'], $first[$role]['email']], [$second[$role]['phone'], $second[$role]['email']]);
            $this->assertTrue($second[$role]['remark']);
        }

        $this->actAs(1);
        $entry = $this->db()->table(Tables::ACTIVITY)->where('meta', 'like', '%"others_covered"%')->where('meta', 'like', '%"record":"role:1 %')->orderBy('id')->value('id');
        (new UndoHandler())->undo((string)$entry);
        $this->changed();
        $back = $this->assertAgree('taken back');
        $this->assertSame([true, true], [$back[1]['phone'], $back[1]['email']]);
        $this->assertSame([$second[2], $second[3], $second[4]], [$back[2], $back[3], $back[4]], 'nobody else is concerned');

        $this->scan(['phone' => 'phone', 'email' => 'email', 'remark' => null]);
        $this->assertSame($back, $this->assertAgree('after another scan'));
        $this->assertSame([1 => 'real', 2 => 'real', 3 => 'real', 4 => 'covered'], $this->announced());
    }

    /** Restricted kinds covered in general, the others by settings of its own; and one with nothing but the columns of new keys. */
    public function testOtherWaysToCoverTheRest(): void
    {
        Settings::set(Settings::MODE, 'on');
        $this->db()->table(Tables::ROLE_ACCESS)->insert(array_map(static fn (int $role): array => ['role_id' => $role, 'enabled' => true, 'scope' => $role === 1 ? 'except_restricted' : 'all'], self::ROLES));
        $this->db()->table(Tables::CALLER_COLUMN)->where('who', 'role:1')->where('column_name', 'ssn')->delete();
        $this->set('new', self::ALL);
        $this->db()->table(Tables::CALLER_COLUMN)->where('who', 'role:2')->delete();
        $this->changed();
        $said = $this->announced();
        $this->assertSame(['covered', 'real', 'real'], [$said[1], $said[2], $said[3]]);
        $this->added();
        $got = $this->assertAgree('first call');
        $this->assertSame([false, true, true], [$got[1]['phone'], $got[2]['phone'], $got[3]['phone']]);
        $this->scan(['phone' => 'phone', 'email' => 'national_id', 'remark' => null]);
        $got = $this->assertAgree('after the scan');
        $this->assertSame([false, true, true], [$got[1]['email'], $got[2]['email'], $got[3]['email']]);
    }

    public function testAiSessionsAgree(): void
    {
        $this->set('role:2:ai', ['cases.born' => ['masked']]); // with those of its role: all of them
        $this->added();
        foreach (['first call', 'after the scan', 'after another'] as $when) {
            foreach (self::ROLES as $role) {
                $this->asAiSession('/api/v2/crm/_table/contacts');
                $got = $this->call($role);
                $this->changed();
                $form = (new Gets(AccessRules::stored(), new Reach()))->form(Subject::role($role, true), CallerColumns::place(10, 'contacts', 'phone'));
                $this->assertSame([$got['phone'], $role === 3], [$form === Gets::REAL, $got['phone']], "$when: AI of role $role");
            }
            $this->app->instance('request', Request::create('/api/v2/crm/_table/contacts'));
            $this->assertTrue($this->call(2)['phone'], 'the role itself has one as stored');
            $this->scan(['phone' => 'phone', 'email' => 'email', 'remark' => null]);
        }
    }

    /** Taking back "not personal" gives everybody what they had before it. */
    public function testADecisionTakenBackLeavesEverybodyAsBefore(): void
    {
        $this->added();
        $this->scan(['phone' => 'phone', 'email' => 'email', 'remark' => null]);
        $this->actAs(1);
        // One caller covers it by hand and gives it back: nothing is stored of that.
        $place = ['service' => 'crm', 'table' => 'contacts', 'column' => 'phone'];
        $born = ['service' => 'crm', 'table' => 'cases', 'column' => 'born'];
        foreach (['masked', 'real'] as $values) {
            (new CallersHandler())->patch(['changes' => [['who' => 'role:2', 'columns' => [$place + ['values' => $values], ['column' => 'email', 'values' => 'masked'] + $place, $born + ['values' => 'masked']]]]]);
            $this->changed();
        }
        $before = $this->assertAgree('before');
        $this->assertSame([false, true, true], [$before[1]['phone'], $before[2]['phone'], $before[3]['phone']]);

        $this->actAs(1);
        (new ColumnHandler())->decide('crm.contacts.phone', ['class' => null, 'reason' => 'a switchboard']);
        $this->changed();
        $this->assertSame([true, true, true, true], array_column($this->assertAgree('not personal'), 'phone'));
        $this->actAs(1);
        $entry = (int)$this->db()->table(Tables::ACTIVITY)->where('kind', 'decision')->max('id');
        (new UndoHandler())->undo((string)$entry);
        $this->changed();
        $this->assertSame($before, $this->assertAgree('taken back'));

        // And back and forth once more.
        foreach ([[true, true, true, true], array_values(array_column($before, 'phone'))] as $phone) {
            $this->actAs(1);
            (new UndoHandler())->undo((string)$this->db()->table(Tables::ACTIVITY)->where('kind', 'decision')->max('id'));
            $this->changed();
            $this->assertSame($phone, array_column($this->assertAgree('again'), 'phone'));
        }
    }

    /** A request that read the settings just before another one stored a new column. */
    public function testTheSettingsWereReadBeforeTheColumnWasStored(): void
    {
        $this->added();
        $this->asRole(1);
        $this->got(); // caches the columns of the caller
        $this->db()->table(Tables::COLUMN)->insert(array_map(static fn (string $c): array => ['service_id' => 10, 'table_name' => 'contacts', 'column_name' => $c, 'verdict' => 'masked', 'class' => $c, 'tier' => 'identity',
            'score' => 80, 'source' => 'detected', 'created_at' => now(), 'updated_at' => now()], ['phone', 'email']));
        $this->db()->table(Tables::COLUMN)->insert(array_map(static fn (string $c): array => ['service_id' => 10, 'table_name' => 'contacts', 'column_name' => $c, 'verdict' => 'clear', 'score' => 0, 'source' => 'detected',
            'created_at' => now(), 'updated_at' => now()], ['remark', 'qty']));
        $this->db()->table(Tables::CALLER_COLUMN)->insert(array_map(static fn (string $c): array => ['who' => 'role:1', 'service_id' => 10, 'table_name' => 'contacts', 'column_name' => $c, 'place' => hash('sha256', CallerColumns::place(10, 'contacts', $c)),
            'gets' => 'masked', 'via' => CallerColumns::BY_SERVER, 'updated_at' => now()], ['phone', 'email']));
        $got = $this->call(1);
        $this->assertSame([false, false], [$got['phone'], $got['email']]);
    }

    /** A table with more columns than one entry can keep. */
    public function testAWideTable(): void
    {
        $names = array_map(static fn (int $n): string => 'a_rather_long_name_of_a_column_for_remarks_' . $n, range(1, 150));
        $this->defineTable('contacts', [['id', 'id', 'clear', null, null], ...array_map(static fn (string $c): array => [$c, 'string', null, null, null], $names)]);
        $this->changed();
        $this->call(1);
        $this->actAs(1);
        $entries = $this->db()->table(Tables::ACTIVITY)->where('meta', 'like', '%"record":"role:1 %')->orderBy('id')->pluck('id');
        $this->assertGreaterThan(1, count($entries));
        foreach ($entries as $entry) {
            (new UndoHandler())->undo((string)$entry);
            $this->changed();
        }
        $this->assertSame(['real'], $this->db()->table(Tables::CALLER_COLUMN)->where('who', 'role:1')->where('table_name', 'contacts')->distinct()->pluck('gets')->all());
        $this->assertSame(150, $this->db()->table(Tables::CALLER_COLUMN)->where('who', 'role:1')->where('table_name', 'contacts')->count());
    }

    /** Where a new column cannot be stored, callers without columns of their own are answered as before. */
    public function testAColumnThatCannotBeStored(): void
    {
        $this->added();
        $this->db()->getPdo()->exec('CREATE TRIGGER full BEFORE INSERT ON dm_column BEGIN SELECT RAISE(FAIL, \'disk is full\'); END');
        $this->assertTrue($this->call(3)['phone']);
        try {
            $phone = $this->call(1)['phone'];
        } catch (\Throwable $e) {
            $phone = false;
        }
        $this->assertFalse($phone);
        $this->db()->getPdo()->exec('DROP TRIGGER full');
        $this->changed();
        $this->assertFalse($this->call(1)['phone']);
    }
}
