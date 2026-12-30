<?php

namespace DreamFactory\Core\Masking\Tests\Unit\Platform;

use DreamFactory\Core\Exceptions\ForbiddenException;
use DreamFactory\Core\Masking\Callers\Effects;
use DreamFactory\Core\Masking\Callers\Gets;
use DreamFactory\Core\Masking\Callers\Reach;
use DreamFactory\Core\Masking\Drafts\Apply;
use DreamFactory\Core\Masking\Drafts\Check;
use DreamFactory\Core\Masking\Resources\Handlers\CallersHandler;
use DreamFactory\Core\Masking\Resources\Handlers\ColumnHandler;
use DreamFactory\Core\Masking\Resources\Handlers\UndoHandler;
use DreamFactory\Core\Masking\Support\AccessRules;
use DreamFactory\Core\Masking\Support\CallerColumns;
use DreamFactory\Core\Masking\Support\Subject;
use DreamFactory\Core\Masking\Support\Tables;
use DreamFactory\Core\Masking\Tests\TestCase;

/** A column nobody has decided about, given to one caller as it is stored: PATCH callers, a draft, undo. */
final class DecidedForOneCallerTest extends TestCase
{
    use ActsAsCaller;
    use CallersOfAnInstance {
        setUp as instance;
    }

    private const CITY = ['service' => 'claims', 'table' => 'members', 'column' => 'city'];
    private const REMARK = ['service' => 'claims', 'table' => 'members', 'column' => 'remark'];
    private const NEW = ['r1' => 1, 'r2' => null];

    protected function setUp(): void
    {
        $this->instance();
        $row = static fn (string $name, string $type, string $verdict, ?string $class, ?string $tier, int $n) => [
            'service_id' => 1, 'table_name' => 'members', 'column_name' => $name, 'verdict' => $verdict, 'class' => $class, 'tier' => $tier, 'score' => 0,
            'source' => 'detected', 'db_type' => $type, 'ordinal' => $n, 'scanned_at' => '2026-01-01 00:00:00',
        ];
        $this->db()->table(Tables::COLUMN)->insert([
            $row('full_name', 'varchar(40)', 'masked', 'person_name', 'identity', 5),
            $row('city', 'varchar(40)', 'clear', null, null, 6), // a place next to the name of a person
            $row('visit_date', 'date', 'review', 'special_category', 'restricted', 7),
            $row('remark', 'text', 'review', 'free_text_pii', 'free_text', 8),
            $row('plan', 'varchar(9)', 'clear', null, null, 9),
        ]);
        $this->forgetMemos();
    }

    private function send(array $payload): array
    {
        $answer = (new CallersHandler())->patch($payload);
        $this->forgetMemos();

        return $answer;
    }

    private function form(string $who, string $column): string
    {
        return (new Gets(AccessRules::stored(), new Reach()))->form(Subject::fromKey($who), CallerColumns::place(1, 'members', $column));
    }

    /** @return array<string,string> column => gets */
    private function stored(string $who = 'role:1'): array
    {
        return $this->db()->table(Tables::CALLER_COLUMN)->where('who', $who)->pluck('gets', 'column_name')->all();
    }

    private static function gets(string $role, string $column, string $gets, array $more = []): array
    {
        return $more + ['role' => $role, 'service' => 'claims', 'table' => 'members', 'column' => $column, 'gets' => $gets, 'why' => null, 'until' => null];
    }

    private static function draft(array $data, array $more = []): array
    {
        $line = static fn (string $component): array => ['service_id' => 1, 'component' => $component, 'verb_mask' => 1, 'requestor_mask' => 1, 'filters' => [], 'filter_op' => 'AND'];

        return $more + [
            'name' => 'Branches', 'data' => $data, 'rights' => ['r1' => [$line('*')], 'r2' => [$line('_table/members')]],
            'roles' => [['ref' => 'r1', 'id' => 1, 'name' => null], ['ref' => 'r2', 'id' => null, 'name' => 'Branch batch']],
        ];
    }

    public function testTheAnswerIsKeptForThisCallerOnly(): void
    {
        $columns = $this->db()->table(Tables::COLUMN)->orderBy('id')->get(['column_name', 'verdict', 'class', 'source'])->all();
        $before = (new CallersHandler())->get();
        $key = self::byId($before)['key|4'];
        $this->assertContains('city', array_column($key['waiting'], 'column'));
        $capture = Effects::capture();

        $answer = $this->send(['changes' => [['kind' => 'key', 'id' => '4', 'columns' => [self::CITY + ['values' => 'real'], self::REMARK + ['values' => 'real']]]]]);
        $after = self::byId($answer);
        $this->assertSame(['city' => 'real', 'remark' => 'real'], $this->stored());
        $this->assertSame([self::CITY, self::REMARK], $after['key|4']['decided']);
        $this->assertSame($key['to_check'] - 2, $after['key|4']['to_check']);
        $this->assertNotContains('city', array_column($after['key|4']['waiting'], 'column'));
        $this->assertSame(self::byId($before)['key|5']['to_check'], $after['key|5']['to_check']);
        $this->assertSame([], $answer['also_changed']);
        $this->assertEquals($columns, $this->db()->table(Tables::COLUMN)->orderBy('id')->get(['column_name', 'verdict', 'class', 'source'])->all(), 'the column itself stays as it was');

        $lines = array_values(array_filter(Effects::changes($capture), static fn (array $c): bool => $c['id'] === 'key:4'));
        $this->assertSame([['undecided', 'real'], ['undecided', 'real']], array_map(static fn (array $c): array => [$c['from'], $c['to']], $lines));
        $this->assertContains('Dashboard gets claims.members.city and claims.members.remark as stored, decided for this caller only', $this->db()->table(Tables::ACTIVITY)->pluck('text')->all());

        // A kind that comes later is for everybody else.
        $this->send(['new_keys' => 'masked', 'changes' => [['who' => 'role:1', 'values' => 'masked'], ['who' => 'role:2', 'values' => 'masked']]]);
        $this->assertSame(['city' => 'real', 'remark' => 'real'], $this->stored(), 'covering the caller as a whole keeps what was decided');
        (new ColumnHandler())->decide('claims.members.city', ['class' => 'postal_code']);
        $this->forgetMemos();
        $this->assertSame(['real', 'masked'], [$this->form('role:1', 'city'), $this->form('role:2', 'city')]);
    }

    public function testAColumnNobodyAsksAboutIsNotStored(): void
    {
        $this->send(['changes' => [['kind' => 'key', 'id' => '4', 'columns' => [['column' => 'plan'] + self::CITY + ['values' => 'real'], ['column' => 'ssn'] + self::CITY + ['values' => 'real']]]]]);
        $this->assertSame([], $this->stored());
    }

    public function testItIsTakenBack(): void
    {
        $this->send(['changes' => [['kind' => 'key', 'id' => '5', 'columns' => [self::REMARK + ['values' => 'real']]]]]);
        $version = (new CallersHandler())->get()['version'];
        $this->send(['changes' => [['kind' => 'key', 'id' => '4', 'columns' => [self::CITY + ['values' => 'real']]]]]);
        (new UndoHandler())->undo((string)$this->db()->table(Tables::ACTIVITY)->max('id'));
        $this->forgetMemos();
        $this->assertSame([[], ['remark' => 'real']], [$this->stored(), $this->stored('role:2')], 'exactly this one');
        $this->assertSame($version, (new CallersHandler())->get()['version']);
    }

    public function testItIsForWhoMayGiveRealValues(): void
    {
        $this->db()->table('user')->insert(['id' => 9, 'name' => 'Other Admin', 'email' => 'other@example.test', 'is_sys_admin' => true]);
        $this->designateRootAdmin(1);
        $this->actAs(9);
        $this->assertSame(['super_admin'], Check::of(self::draft([self::gets('r2', 'city', 'real')]), self::NEW)['needs']);
        $this->assertSame([], Check::of(self::draft([self::gets('r2', 'plan', 'real'), self::gets('r2', 'city', 'held')]), self::NEW)['needs']);
        try {
            $this->send(['changes' => [['kind' => 'key', 'id' => '4', 'columns' => [self::CITY + ['values' => 'real']]]]]);
            $this->fail('it was stored');
        } catch (ForbiddenException $e) {
        }
        $this->assertSame([], $this->stored());
    }

    public function testTheColumnsOfADraft(): void
    {
        $said = Check::of(self::draft([self::gets('r2', 'city', 'real'), self::gets('r2', 'visit_date', 'held')]), self::NEW);
        $this->assertSame(['r2'], array_values(array_unique(array_column($said['columns'], 'role'))), 'a role that exists and changes nowhere is not listed');
        $columns = array_column($said['columns'], null, 'column');
        $this->assertArrayNotHasKey('plan', $columns);

        $city = $columns['city'];
        $this->assertSame([true, true, 'real', 'held', null], [$city['undecided'], $city['decided'], $city['gets'], $city['preset'], $city['now']]);
        $this->assertSame(['with_person', 'place'], [$city['why']['code'], $city['why']['what']]);
        $this->assertSame(['real', 'held'], array_column($city['choices'], 'gets'));
        $this->assertSame('***', $city['choices'][1]['example']);

        $visit = $columns['visit_date'];
        $this->assertSame(['date_of_service', 'looks like a date of service'], [$visit['why']['code'], $visit['why']['text']]);
        $this->assertSame(['held', 'held', ['real', 'covered', 'held']], [$visit['gets'], $visit['preset'], array_column($visit['choices'], 'gets')]);
        $this->assertSame([true, false], [$columns['remark']['undecided'], $columns['remark']['decided']]);

        // Held is not decided; nothing of it is, and it is another word.
        $this->assertSame([false, 'format:nothing', 'held', '***'], [$visit['decided'], $visit['nothing']['gets'], $columns['remark']['nothing']['format'], $city['nothing']['example']]);
        $chosen = array_column(Check::of(self::draft([self::gets('r2', 'city', 'format:nothing')]), self::NEW)['columns'], null, 'column')['city'];
        $this->assertSame([true, 'format:nothing'], [$chosen['decided'], $chosen['gets']]);

        $ssn = $columns['ssn'];
        $this->assertNull($ssn['nothing']);
        $this->assertSame([false, 'covered', false], [$ssn['undecided'], $ssn['preset'], in_array('held', array_column($ssn['choices'], 'gets'), true)]);
        $this->assertNotNull(array_column($ssn['choices'], 'example', 'gets')['real'], 'made up, not read');

        // A form that is not offered is said with what it leaves.
        $dots = array_column(Check::of(self::draft([self::gets('r2', 'ssn', 'format:redact'), self::gets('r2', 'visit_date', 'format:redact')]), self::NEW)['columns'], null, 'column');
        foreach (['ssn', 'visit_date'] as $name) {
            $this->assertContains($dots[$name]['gets'], array_column($dots[$name]['choices'], 'gets'), $name);
        }

        $looked = Check::of(self::draft([], ['look' => [['role' => 'r1', 'service' => 'claims', 'table' => 'members']]]), self::NEW);
        $of = array_values(array_filter($looked['columns'], static fn (array $c): bool => $c['role'] === 'r1'));
        $this->assertSame([['members'], 'real'], [array_values(array_unique(array_column($of, 'table'))), array_column($of, 'now', 'column')['city']]);
    }

    /** What each choice says is what can be sent. */
    public function testEveryChoiceCanBeMade(): void
    {
        foreach (Check::of(self::draft([]), self::NEW)['columns'] as $column) {
            foreach ($column['choices'] as $choice) {
                $then = array_column(Check::of(self::draft([self::gets('r2', $column['column'], $choice['gets'])]), self::NEW)['columns'], null, 'column')[$column['column']];
                $this->assertSame($choice['gets'], $then['gets'], $column['column']);
            }
        }
    }

    public function testWhoElseGetsSomethingDifferent(): void
    {
        $this->assertSame([], Check::of(self::draft([self::gets('r2', 'city', 'real'), self::gets('r2', 'ssn', 'covered')]), self::NEW)['moved']);
        $moved = array_column(Check::of(self::draft([self::gets('r1', 'city', 'held')]), self::NEW)['moved'], null, 'caller');
        $this->assertEqualsCanonicalizing(['key:4', 'agent:8', 'person:2:1'], array_keys($moved), 'everybody with this role');
        $this->assertSame([['service' => 'claims', 'table' => 'members', 'column' => 'city', 'was' => 'real', 'is' => 'held']], $moved['key:4']['columns']);

        // A key that gets another role gets what that role gets.
        $keys = ['keys' => [['ref' => 'k1', 'id' => 5, 'name' => null, 'role' => 'r2']]];
        $moved = Check::of(self::draft([self::gets('r2', 'ssn', 'covered')], $keys), self::NEW)['moved'];
        $this->assertSame([['key:5', 'ssn']], array_map(static fn (array $m): array => [$m['caller'], $m['columns'][0]['column']], $moved));
    }

    public function testADraftKeepsTheAnswer(): void
    {
        $draft = self::draft([self::gets('r1', 'city', 'real')]);
        $this->assertNotSame(Check::of(self::draft([]), self::NEW)['seen'], Check::of($draft, self::NEW)['seen']);
        Apply::of($draft, ['r1' => 1, 'r2' => null])();
        $this->assertSame(['city' => 'real'], $this->stored());
        $this->assertSame([], Check::of($draft, self::NEW)['moved']);
    }

    /** With `ai`, what the role gets is for its AI sessions too. */
    public function testAiSessionsAsWell(): void
    {
        $this->send(['new_keys' => 'masked', 'changes' => [['who' => 'role:1', 'values' => 'masked'], ['who' => 'role:1:ai', 'values' => 'masked']]]);
        Apply::of(self::draft([self::gets('r1', 'remark', 'real')]), ['r1' => 1, 'r2' => null])();
        $this->forgetMemos();
        $this->assertSame(['real', 'masked'], [$this->form('role:1', 'remark'), $this->form('role:1:ai', 'remark')]);
        $draft = self::draft([self::gets('r1', 'remark', 'real', ['ai' => true])]);
        $this->assertSame(['agent:8'], array_column(Check::of($draft, self::NEW)['moved'], 'caller'));
        Apply::of($draft, ['r1' => 1, 'r2' => null])();
        $this->forgetMemos();
        $this->assertSame(['real', 'real'], [$this->form('role:1', 'remark'), $this->form('role:1:ai', 'remark')]);
    }
}
