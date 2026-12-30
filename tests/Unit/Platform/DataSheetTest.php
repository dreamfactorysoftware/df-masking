<?php

namespace DreamFactory\Core\Masking\Tests\Unit\Platform;

use DreamFactory\Core\Components\InternalServiceRequest;
use DreamFactory\Core\Masking\Callers\Gets;
use DreamFactory\Core\Masking\Callers\Reach;
use DreamFactory\Core\Masking\Resources\DataSheet;
use DreamFactory\Core\Masking\Resources\Handlers\CallersHandler;
use DreamFactory\Core\Masking\Sheet\Sheet;
use DreamFactory\Core\Masking\Support\AccessRules;
use DreamFactory\Core\Masking\Support\CallerColumns;
use DreamFactory\Core\Masking\Support\ColumnGroups;
use DreamFactory\Core\Masking\Support\Settings;
use DreamFactory\Core\Masking\Support\Subject;
use DreamFactory\Core\Masking\Support\Tables;
use DreamFactory\Core\Masking\Tests\TestCase;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;

/** Which personal data every role gets, on one sheet. */
final class DataSheetTest extends TestCase
{
    use ActsAsCaller;
    use CallersOfAnInstance;

    private function sheet(?string $service = null, ?int $role = null): array
    {
        $this->forgetMemos();

        return json_decode(json_encode(Sheet::of($service, $role)), true);
    }

    private static function table(array $sheet, string $name): array
    {
        return array_column($sheet['tables'], null, 'table')[$name];
    }

    /** @return array<string,array<string,string>> kind => by */
    private static function by(array $sheet, string $table): array
    {
        return array_column(self::table($sheet, $table)['kinds'], 'by', 'kind');
    }

    private function add(string $table, string $column, string $verdict, ?string $class, string $tier = 'identity', int $service = 1): void
    {
        $this->db()->table(Tables::COLUMN)->insert([
            'service_id' => $service, 'table_name' => $table, 'column_name' => $column, 'verdict' => $verdict, 'class' => $class, 'tier' => $tier,
            'score' => 90, 'source' => 'detected', 'db_type' => 'varchar(40)', 'ordinal' => 9, 'scanned_at' => '2026-01-01 00:00:00',
        ]);
    }

    public function testRealByDefaultAndCoveredForOne(): void
    {
        $sheet = $this->sheet();
        $this->assertSame(['version', 'apis', 'tables', 'roles', 'yes', 'hours', 'you', 'meta'], array_keys($sheet));
        $all = ['role:1' => 'real', 'role:2' => 'real', 'role:3' => 'real'];
        $this->assertSame(['national_id' => $all, 'email' => $all], self::by($sheet, 'members'));
        $this->assertSame(['special_category' => ['role:1' => 'real', 'role:3' => 'real']], self::by($sheet, 'claims'), 'only roles that can read the table');
        $this->assertSame(['role:1', 'role:2', 'role:3'], array_keys($sheet['roles']), 'AI sessions get the same');
        $this->assertSame([3, 2, 3], array_column($sheet['roles'], 'no_reason'));
        $this->assertSame($sheet['roles']['role:1']['mask'], $sheet['roles']['role:3']['mask']);
        $this->assertNotSame($sheet['roles']['role:1']['mask'], $sheet['roles']['role:2']['mask']);
        $this->assertSame(['role:1' => true, 'role:2' => true, 'role:3' => true, 'admins' => true], $sheet['you']['shown']);
        $this->assertSame([[], []], [$sheet['yes'], $sheet['hours']]);
        $this->assertSame('claims', $sheet['apis'][0]['service']);
        $this->assertSame([true, 0, [], 0], [$sheet['apis'][0]['covered_by_masking'], $sheet['apis'][0]['waiting'], $sheet['apis'][0]['deciders'], $sheet['apis'][0]['asked']]);
        $this->assertNotNull($sheet['apis'][0]['scanned_at']);

        (new CallersHandler())->patch(['changes' => [['kind' => 'key', 'id' => '5', 'values' => 'masked']]]);
        $sheet = $this->sheet();
        $this->assertSame(['role:1' => 'real', 'role:2' => 'covered', 'role:3' => 'real'], self::by($sheet, 'members')['email']);
        $this->assertSame(0, $sheet['roles']['role:2']['no_reason']);
    }

    public function testAiSessionsWhereTheyDiffer(): void
    {
        (new CallersHandler())->patch(['changes' => [['kind' => 'agent', 'id' => 'agent:8', 'values' => 'masked']]]);
        $sheet = $this->sheet();
        $this->assertSame(['role:1', 'role:1:ai', 'role:2', 'role:3'], array_keys($sheet['roles']));
        $this->assertSame(['role:1' => 'real', 'role:1:ai' => 'covered', 'role:2' => 'real', 'role:3' => 'real'], self::by($sheet, 'members')['email']);
    }

    public function testOneColumnOfAKindAndTheSameAsForEnforcement(): void
    {
        $this->add('members', 'email_2', 'masked', 'email');
        Settings::set(Settings::MODE, 'on');
        $this->db()->table(Tables::CALLER_COLUMN)->insert([
            'who' => 'role:1', 'service_id' => 1, 'table_name' => 'members', 'column_name' => 'email', 'place' => hash('sha256', CallerColumns::place(1, 'members', 'email')),
            'gets' => 'real', 'class' => null, 'updated_by' => 'x', 'updated_at' => now(),
        ]);
        \DreamFactory\Core\Masking\Support\PolicyVersion::bump();
        $sheet = $this->sheet();
        $this->assertSame(['role:1' => 'part', 'role:2' => 'covered', 'role:3' => 'covered'], array_intersect_key(self::by($sheet, 'members')['email'], ['role:1' => 1, 'role:2' => 1, 'role:3' => 1]));
        $this->assertSame(['role:1' => ['email_2']], self::table($sheet, 'members')['part'], 'which ones come covered');
        $this->assertSame([false, true, true, false], [$sheet['you']['shown']['role:1'], $sheet['you']['shown']['role:2'], $sheet['you']['shown']['role:3'], $sheet['you']['shown']['admins']]);
        $this->assertSame(1, $sheet['roles']['role:1']['no_reason']);

        $reach = new Reach();
        $gets = new Gets(AccessRules::stored(), $reach);
        foreach ($sheet['tables'] as $table) {
            foreach ($table['kinds'] as $kind) {
                foreach ($kind['by'] as $who => $by) {
                    $subject = Subject::fromKey($who);
                    $this->assertTrue($reach->mayRead($subject, 1, $table['table']));
                    $each = array_unique(array_map(static fn (string $c): bool => $gets->column($subject, CallerColumns::place(1, $table['table'], $c)), $kind['columns']));
                    $this->assertSame(count($each) > 1 ? 'part' : (reset($each) ? 'real' : 'covered'), $by);
                }
            }
        }
    }

    public function testWhatNobodyHasDecidedAbout(): void
    {
        $this->add('members', 'note_2', 'review', 'person_name');
        $this->add('plans', 'title', 'clear', null);
        $sheet = $this->sheet();
        $waiting = ColumnGroups::toDecide([1 => 'claims']);
        $this->assertSame(count($waiting), $sheet['apis'][0]['waiting']);
        $this->assertSame(['columns' => ['note_2'], 'by' => ['role:1' => 'real', 'role:2' => 'real', 'role:3' => 'real']], self::table($sheet, 'members')['open']);
        $this->assertArrayNotHasKey('person_name', self::by($sheet, 'members'));
        $this->assertSame(3, $sheet['roles']['role:1']['no_reason'], 'what waits needs a decision and not a reason');
        Settings::set(Settings::MODE, 'on');
        $this->assertSame('covered', self::table($this->sheet(), 'members')['open']['by']['role:1']);
        $plans = self::table($sheet, 'plans');
        $this->assertSame([true, [], []], [$plans['looked_at'], $plans['kinds'], $plans['held']]);
    }

    public function testWhatIsHeldAndInAFormatOfItsOwn(): void
    {
        $this->add('members', 'note_2', 'review', 'person_name');
        $this->add('members', 'misc', 'clear', null);
        $this->add('members', 'born', 'masked', 'date_of_birth', 'quasi');
        $this->db()->table(Tables::COLUMN)->where('column_name', 'born')->update(['db_type' => 'date']);
        $set = fn (string $who, array $columns) => (new CallersHandler())->patch(['changes' => [['who' => $who, 'columns' => array_map(
            static fn (string $c, string $values): array => ['service' => 'claims', 'table' => 'members', 'column' => $c] + (str_contains($values, ':')
                ? ['values' => 'masked', 'format' => substr($values, 7)] : ['values' => $values]),
            array_keys($columns),
            $columns
        )]]]);
        $set('role:1', ['note_2' => 'held', 'misc' => 'held']);
        $sheet = $this->sheet();
        $members = self::table($sheet, 'members');
        $this->assertEqualsCanonicalizing(['note_2', 'misc'], $members['held']['role:1']);
        $this->assertSame(['role:1'], array_keys($members['held']));
        $this->assertSame(['role:1' => 'covered', 'role:2' => 'real', 'role:3' => 'real'], $members['open']['by']);
        $this->assertNotSame($sheet['roles']['role:1']['mask'], $sheet['roles']['role:3']['mask']);

        $this->assertSame([], $members['nothing']);
        $was = $set('role:3', ['misc' => 'format:nothing'])['previous'];
        $chosen = self::table($this->sheet(), 'members');
        $this->assertSame([['role:3' => ['misc']], ['role:1']], [$chosen['nothing'], array_keys($chosen['held'])]);
        $this->assertSame([[], []], [$chosen['numbers'], $chosen['empty']]);
        (new CallersHandler())->patch(['previous' => $was]);

        // With a kind it is no longer held but masked.
        $this->db()->table(Tables::COLUMN)->where('column_name', 'note_2')->update(['verdict' => 'masked']);
        \DreamFactory\Core\Masking\Support\PolicyVersion::bump();
        $sheet = $this->sheet();
        $this->assertSame(['misc'], self::table($sheet, 'members')['held']['role:1']);
        $this->assertSame(['role:1' => 'covered', 'role:2' => 'real', 'role:3' => 'real'], self::by($sheet, 'members')['person_name']);

        // Both get the year of birth covered, in two ways.
        $set('role:2', ['born' => 'masked']);
        $same = $this->sheet()['roles']['role:2']['mask'];
        $set('role:2', ['born' => 'format:year_month']);
        $sheet = $this->sheet();
        $this->assertSame('covered', self::by($sheet, 'members')['date_of_birth']['role:2']);
        $this->assertNotSame($same, $sheet['roles']['role:2']['mask']);
    }

    public function testWhatStandsInPlaceOfAColumn(): void
    {
        $this->add('members', 'plan_id', 'clear', null);
        $this->db()->table(Tables::COLUMN)->where('column_name', 'plan_id')->update(['db_type' => 'integer']);
        $this->add('members', 'misc', 'clear', null);
        $this->add('members', 'born', 'masked', 'date_of_birth', 'quasi');
        $this->add('members', 'pay', 'masked', 'financial_personal', 'restricted');
        $this->db()->table(Tables::COLUMN)->where('column_name', 'pay')->update(['db_type' => 'integer']);
        // Undecided, a number, and covered for one caller in a form that leaves nothing of a number.
        $this->add('members', 'plan_no', 'review', 'national_id', 'restricted');
        $this->db()->table(Tables::COLUMN)->where('column_name', 'plan_no')->update(['db_type' => 'integer']);
        $this->add('members', 'open_id', 'review', 'national_id', 'restricted');
        $this->db()->table(Tables::COLUMN)->where('column_name', 'open_id')->update(['db_type' => 'integer']);
        $column = static fn (string $name): array => ['service' => 'claims', 'table' => 'members', 'column' => $name, 'values' => 'masked'];
        (new CallersHandler())->patch(['changes' => [['who' => 'role:3', 'columns' => [
            $column('plan_id') + ['format' => 'nothing'], $column('misc') + ['format' => 'nothing'], $column('born') + ['format' => 'null'], $column('pay'), $column('plan_no') + ['format' => 'redact'],
        ]]]]);
        $members = self::table($this->sheet(), 'members');
        $this->assertEqualsCanonicalizing(['plan_id', 'misc'], $members['nothing']['role:3']);
        $this->assertEqualsCanonicalizing(['plan_id', 'open_id'], $members['numbers'], 'a key keeps rows apart with another number');
        $this->assertSame(['role:3'], array_keys($members['empty']));
        $this->assertEqualsCanonicalizing(['born', 'pay', 'plan_no'], $members['empty']['role:3'], 'a number has no text to stand in its place');
    }

    public function testApisThatAreOffOrNotCovered(): void
    {
        $this->db()->table('service')->insert(['id' => 2, 'name' => 'asleep', 'label' => 'Asleep', 'type' => 'sqlite', 'is_active' => false]);
        $this->add('people', 'email', 'masked', 'email', 'identity', 2);
        \DreamFactory\Core\Masking\Support\PolicyVersion::bump();
        $sheet = $this->sheet();
        $this->assertSame(['asleep', 'claims'], array_column($sheet['apis'], 'service'));
        $this->assertSame([['service' => 'asleep', 'kind' => []]], array_map(static fn (array $t) => ['service' => $t['service'], 'kind' => $t['kinds'][0]['by'] ?? []], array_filter($sheet['tables'], static fn ($t) => $t['table'] === 'people')));
        $this->assertSame(['claims'], array_column($this->sheet('claims')['apis'], 'service'));
        $this->assertSame(['role:2'], array_keys($this->sheet(null, 2)['roles']));
        $this->assertSame([], array_diff(array_keys(self::by($this->sheet(null, 2), 'members')['email']), ['role:2']));
    }

    public function testWhatPeopleSaid(): void
    {
        $this->assertSame([], $this->sheet()['yes']);
        foreach ([Tables::YES, Tables::CALLER_HOURS, Tables::DECIDER, Tables::QUESTION, 'system_contact'] as $table) {
            Schema::dropIfExists($table);
        }
        Schema::create(Tables::YES, static function ($t) {
            $t->bigIncrements('id');
            foreach (['who', 'class', 'answer', 'why', 'by_name', 'how', 'said_on', 'until', 'places', 'ended_at'] as $name) {
                $t->text($name)->nullable();
            }
            $t->integer('service_id');
        });
        Schema::create(Tables::CALLER_HOURS, static function ($t) {
            $t->bigIncrements('id');
            $t->string('who');
            $t->integer('service_id');
            $t->dateTime('ends_at');
            $t->dateTime('ended_at')->nullable();
        });
        Schema::create('system_contact', static function ($t) {
            $t->bigIncrements('id');
            $t->string('name');
            $t->integer('deputy_id')->nullable();
            $t->dateTime('removed_at')->nullable();
        });
        Schema::create(Tables::DECIDER, static function ($t) {
            $t->bigIncrements('id');
            $t->integer('service_id');
            $t->integer('contact_id');
        });
        Schema::create(Tables::QUESTION, static function ($t) {
            $t->bigIncrements('id');
            $t->integer('service_id');
            $t->string('state');
        });
        $this->add('members', 'email_2', 'masked', 'email');
        $yes = ['service_id' => 1, 'answer' => 'real', 'why' => 'Letters', 'by_name' => 'Anna Berg', 'how' => 'page', 'said_on' => '2026-12-28', 'until' => '2027-03-31', 'ended_at' => null];
        DB::table(Tables::YES)->insert([
            ['who' => 'role:1', 'class' => 'email', 'places' => '[["members","email"]]'] + $yes,
            ['who' => 'role:2', 'class' => 'email', 'places' => '["members.email","members.email_2"]', 'answer' => 'covered'] + $yes,
            ['who' => 'role:3', 'class' => 'email', 'places' => '[{"table":"members","column":"email"}]', 'ended_at' => '2026-12-28 00:00:00'] + $yes,
        ]);
        DB::table(Tables::CALLER_HOURS)->insert([
            ['who' => 'role:2', 'service_id' => 1, 'ends_at' => gmdate('Y-m-d H:i:s', time() + 3600), 'ended_at' => null],
            ['who' => 'role:2', 'service_id' => 1, 'ends_at' => gmdate('Y-m-d H:i:s', time() - 3600), 'ended_at' => null],
        ]);
        DB::table('system_contact')->insert([['name' => 'Anna Berg', 'deputy_id' => 2], ['name' => 'Carl Ode', 'deputy_id' => null]]);
        DB::table(Tables::DECIDER)->insert(['service_id' => 1, 'contact_id' => 1]);
        DB::table(Tables::QUESTION)->insert([['service_id' => 1, 'state' => 'open'], ['service_id' => 1, 'state' => 'answered']]);

        $sheet = $this->sheet();
        $this->assertSame([
            ['id' => 1, 'who' => 'role:1', 'service' => 'claims', 'kind' => 'email', 'answer' => 'real', 'why' => 'Letters', 'columns' => 1, 'found_since' => 1,
                'by' => 'Anna Berg', 'said_on' => '2026-12-28', 'until' => '2027-03-31', 'still_so' => true],
            ['id' => 2, 'who' => 'role:2', 'service' => 'claims', 'kind' => 'email', 'answer' => 'covered', 'why' => 'Letters', 'columns' => 2, 'found_since' => 0,
                'by' => 'Anna Berg', 'said_on' => '2026-12-28', 'until' => '2027-03-31', 'still_so' => false],
        ], $sheet['yes']);
        $this->assertSame([2, 2, 3], array_column($sheet['roles'], 'no_reason'), 'a yes that is no longer so is no reason');
        $this->assertSame([1, 1, 0], array_column($sheet['roles'], 'yes'));
        $this->assertSame([1], array_column($sheet['hours'], 'id'));
        $this->assertMatchesRegularExpression('/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/', $sheet['hours'][0]['ends_at']);
        $this->assertSame([[['contact_id' => 1, 'name' => 'Anna Berg', 'deputy' => 'Carl Ode']], 1], [$sheet['apis'][0]['deciders'], $sheet['apis'][0]['asked']]);
    }

    public function testTheRequest(): void
    {
        $call = function (array $query, string $path = ''): array {
            $request = new InternalServiceRequest();
            $request->setMethod('GET');
            $request->setParameters($query);
            $answer = (new DataSheet(['name' => 'data_sheet']))->handleRequest($request, $path);

            return [$answer->getStatusCode(), $answer->getContent()];
        };
        $this->assertSame(200, $call([])[0]);
        $this->assertStringContainsString('"held":{}', json_encode($call(['service' => 'claims'])[1]));
        foreach ([[404, 'service', ['service' => 'no']], [404, 'role', ['role' => '99']], [400, 'role', ['role' => 'x']]] as [$status, $code, $query]) {
            [$is, $error] = $call($query);
            $this->assertSame([$status, $code], [$is, $error['error']['context']['code']]);
        }
        $this->assertSame(404, $call([], 'x')[0]);
        $this->actAs(1, true, 1);
        $this->assertSame([403, 'full_admins_only'], [$call([])[0], $call([])[1]['error']['context']['code']]);
    }

    public function testALargeServer(): void
    {
        $db = $this->db();
        $db->transaction(function () use ($db): void {
            for ($s = 2; $s <= 14; $s++) {
                $db->table('service')->insert(['id' => $s, 'name' => "db$s", 'label' => "Db $s", 'type' => 'sqlite']);
            }
            $rows = [];
            for ($t = 0; $t < 212; $t++) {
                for ($c = 0; $c < 20; $c++) {
                    $rows[] = [
                        'service_id' => $t % 14 + 1, 'table_name' => "table_$t", 'column_name' => "column_$c", 'verdict' => $c < 7 ? 'masked' : ($c === 7 ? 'review' : 'clear'),
                        'class' => $c < 8 ? ['email', 'national_id', 'person_name', 'date_of_birth'][$c % 4] : null, 'tier' => 'identity', 'score' => 90, 'source' => 'detected',
                        'db_type' => 'varchar(40)', 'ordinal' => $c, 'scanned_at' => '2026-01-01 00:00:00',
                    ];
                }
            }
            foreach (array_chunk($rows, 50) as $some) {
                $db->table(Tables::COLUMN)->insert($some);
            }
            for ($r = 10; $r < 51; $r++) {
                $db->table('role')->insert(['id' => $r, 'name' => "Role $r"]);
                $db->table('role_service_access')->insert(['role_id' => $r, 'service_id' => null, 'component' => '*', 'verb_mask' => 1, 'requestor_mask' => 1]);
                $db->table(Tables::CALLER_COLUMN)->insert([
                    'who' => "role:$r", 'service_id' => 1, 'table_name' => 'table_0', 'column_name' => 'column_1', 'place' => hash('sha256', CallerColumns::place(1, 'table_0', 'column_1')),
                    'gets' => 'real', 'class' => null, 'updated_by' => 'x', 'updated_at' => now(),
                ]);
            }
        });
        Settings::set(Settings::MODE, 'on');
        \DreamFactory\Core\Masking\Support\PolicyVersion::bump();
        $this->sheet();
        $db->flushQueryLog();
        $db->enableQueryLog();
        $time = INF;
        for ($i = 0; $i < 3; $i++) {
            $start = microtime(true);
            $sheet = Sheet::of();
            $time = min($time, microtime(true) - $start);
        }
        fwrite(STDERR, sprintf("\n%.3f s, %d queries, %d kB\n", $time, count($db->getQueryLog()) / 3, strlen(json_encode($sheet)) / 1024));
        $this->assertCount(214, $sheet['tables']);
        $this->assertLessThan(0.5, $time);
    }
}
