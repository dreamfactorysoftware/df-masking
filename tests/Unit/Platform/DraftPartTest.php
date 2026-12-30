<?php

namespace DreamFactory\Core\Masking\Tests\Unit\Platform;

use DreamFactory\Core\Exceptions\BadRequestException;
use DreamFactory\Core\Exceptions\ForbiddenException;
use DreamFactory\Core\Masking\Callers\Gets;
use DreamFactory\Core\Masking\Callers\Reach;
use DreamFactory\Core\Masking\Drafts\Apply;
use DreamFactory\Core\Masking\Drafts\Check;
use DreamFactory\Core\Masking\Resources\Handlers\CallersHandler;
use DreamFactory\Core\Masking\Resources\Handlers\RehearsalHandler;
use DreamFactory\Core\Masking\Support\AccessRules;
use DreamFactory\Core\Masking\Support\CallerColumns;
use DreamFactory\Core\Masking\Support\EffectiveValues;
use DreamFactory\Core\Masking\Support\MaskingPart;
use DreamFactory\Core\Masking\Support\PolicyVersion;
use DreamFactory\Core\Masking\Support\Subject;
use DreamFactory\Core\Masking\Support\Tables;
use DreamFactory\Core\Masking\Tests\TestCase;
use DreamFactory\Core\System\Contracts\RulePart;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;

/** The part of a draft (system/rule_draft) that says which role gets which columns. */
final class DraftPartTest extends TestCase
{
    use ActsAsCaller;
    use CallersOfAnInstance;

    private static function line(string $component, int $verbs = 1): array
    {
        return ['service_id' => 1, 'component' => $component, 'verb_mask' => $verbs, 'requestor_mask' => 1, 'filters' => [], 'filter_op' => 'AND'];
    }

    private static function gets(string $role, string $table, string $column, string $gets, array $more = []): array
    {
        return $more + ['role' => $role, 'service' => 'claims', 'table' => $table, 'column' => $column, 'gets' => $gets, 'why' => null, 'until' => null];
    }

    /** r1 is the role of the dashboard, r2 a new one that may read and add members. */
    private static function draft(array $data, array $rights = []): array
    {
        return [
            'name' => 'Branches', 'data' => $data, 'rights' => $rights + ['r1' => [self::line('*')], 'r2' => [self::line('_table/members', 3)]],
            'roles' => [['ref' => 'r1', 'id' => 1, 'name' => null], ['ref' => 'r2', 'id' => null, 'name' => 'Branch batch']],
        ];
    }

    private const NEW = ['r1' => 1, 'r2' => null];

    /** What a role gets, by what is stored and the caches in use. */
    private static function live(int $role, string $table, string $column, string $tier): bool
    {
        return EffectiveValues::live()->getsColumn(Subject::role($role), CallerColumns::place(1, $table, $column), $tier);
    }

    private function counts(): array
    {
        return array_map(fn (string $table) => $this->db()->table($table)->get()->all(), [Tables::CALLER_COLUMN, Tables::ROLE_ACCESS, Tables::ACTIVITY, 'role', 'app']);
    }

    public function testItIsOffered(): void
    {
        $this->assertTrue((new MaskingPart())->offers(RulePart::DRAFT));
    }

    public function testWhatADraftWouldMean(): void
    {
        $before = $this->counts();
        $draft = self::draft([self::gets('r1', 'members', 'ssn', 'covered'), self::gets('r2', 'members', 'ssn', 'covered')]);
        $answer = (new MaskingPart())->check($draft, self::NEW);
        $this->assertEquals($before, $this->counts(), 'nothing is stored');
        $this->assertSame([[], []], [$answer['missing'], $answer['needs']]);
        $columns = array_column($answer['new_roles'][0]['columns'], null, 'column');
        $this->assertSame(['r2', 'worked_out'], [$answer['new_roles'][0]['role'], $answer['new_roles'][0]['from']]);
        $this->assertSame(['ssn', 'email'], array_keys($columns), 'the tables it may read, and no others');
        $this->assertSame(['covered', 'real'], [$columns['ssn']['gets'], $columns['email']['gets']]);
        $this->assertNotNull($columns['ssn']['format']);
        $this->assertSame([null, null], [$columns['email']['format'], $columns['email']['example']]);
        $this->assertSame([['role' => 'r2', 'service' => 'claims', 'table' => 'members', 'code' => 'create_while_covered', 'columns' => 1]], $answer['blocks']);

        $callers = array_column($answer['rehearsal']['callers'], null, 'id');
        $this->assertSame(['ssn'], array_column($callers['4']['columns'], 'column'));
        $this->assertNotContains('role', array_column($answer['rehearsal']['callers'], 'kind'));

        $brief = Check::of(['brief' => true] + $draft, self::NEW);
        $this->assertSame([null, $answer['seen']], [$brief['rehearsal'], $brief['seen']]);
        $this->assertNotSame($answer['seen'], Check::of(['brief' => true] + self::draft([self::gets('r1', 'members', 'ssn', 'covered')]), self::NEW)['seen']);
    }

    /** Settings that change in between change `seen` as well. */
    public function testSeenKnowsTheSettings(): void
    {
        $draft = ['brief' => true] + self::draft([self::gets('r2', 'members', 'ssn', 'covered')]);
        $seen = Check::of($draft, self::NEW)['seen'];
        $this->assertSame($seen, Check::of($draft, self::NEW)['seen']);
        (new CallersHandler())->patch(['changes' => [['kind' => 'key', 'id' => '4', 'columns' => [['service' => 'claims', 'table' => 'members', 'column' => 'email', 'values' => 'masked']]]]]);
        $this->assertNotSame($seen, Check::of($draft, self::NEW)['seen']);
    }

    /** What the check says of a role that is still to be made is what the role gets when it is made. */
    public function testTheCheckSaysWhatComes(): void
    {
        $data = [self::gets('r2', 'members', 'ssn', 'covered'), self::gets('r2', 'members', 'email', 'format:redact'), self::gets('r1', 'claims', 'member_id', 'covered')];
        $said = Check::of(self::draft($data), self::NEW);
        $this->db()->table('role')->insert(['id' => 14, 'name' => 'Branch batch']);
        $this->db()->table('role_service_access')->insert(['role_id' => 14, 'service_id' => 1, 'component' => '_table/members', 'verb_mask' => 3, 'requestor_mask' => 1]);
        $after = Apply::of(self::draft($data), ['r1' => 1, 'r2' => 14]);
        $this->assertInstanceOf(\Closure::class, $after);
        $after();
        $reach = new Reach();
        $gets = new Gets(AccessRules::stored(), $reach);
        foreach ($said['new_roles'][0]['columns'] as $column) {
            $form = $gets->form(Subject::role(14), CallerColumns::place(1, $column['table'], $column['column']));
            $this->assertSame($column['gets'], $form === Gets::MASKED ? 'covered' : $form, $column['column']);
        }
        $this->assertSame([false, false, false], [self::live(14, 'members', 'ssn', 'restricted'), self::live(14, 'members', 'email', 'identity'), self::live(1, 'claims', 'member_id', 'restricted')]);
        $this->assertTrue(self::live(1, 'members', 'ssn', 'restricted'), 'nothing else changes');
    }

    public function testRealValuesAreForSuperAdministrators(): void
    {
        (new CallersHandler())->patch(['changes' => [['kind' => 'key', 'id' => '4', 'values' => 'masked']]]);
        $draft = self::draft([self::gets('r1', 'members', 'ssn', 'real')]);
        $this->assertSame([], Check::of($draft, self::NEW)['needs']);
        $this->db()->table('user')->insert(['id' => 9, 'name' => 'Other Admin', 'email' => 'other@example.test', 'is_sys_admin' => true]);
        $this->designateRootAdmin(1);
        $this->actAs(9);
        $needs = Check::of($draft, self::NEW)['needs'];
        $before = $this->db()->table(Tables::CALLER_COLUMN)->get()->all();
        try {
            Apply::of($draft, ['r1' => 1, 'r2' => null]);
            $refused = false;
        } catch (ForbiddenException $e) {
            $refused = true;
        }
        $this->assertSame([['super_admin'], true], [$needs, $refused], 'the check knows what apply refuses');
        $this->assertEquals($before, $this->db()->table(Tables::CALLER_COLUMN)->get()->all());
    }

    /** It is taken back with the transaction around it, and nobody goes by what was not stored. */
    public function testItGoesBackWithTheTransaction(): void
    {
        $this->assertTrue(self::live(1, 'members', 'ssn', 'restricted'));
        $draft = self::draft([self::gets('r1', 'members', 'ssn', 'covered')]);
        $after = null;
        $version = PolicyVersion::current();
        try {
            DB::transaction(function () use ($draft, &$after): void {
                $after = Apply::of($draft, ['r1' => 1, 'r2' => null]);
                $this->assertFalse(self::live(1, 'members', 'ssn', 'restricted'), 'another call reads it in between');
                throw new \RuntimeException('It broke here.');
            });
        } catch (\RuntimeException $e) {
            $after();
        }
        $this->assertSame(0, $this->db()->table(Tables::CALLER_COLUMN)->count());
        $this->assertTrue(self::live(1, 'members', 'ssn', 'restricted'));
        $this->assertGreaterThan($version, PolicyVersion::current());
    }

    /** A call before the commit keeps the settings from before under the new number; they do not stay. */
    public function testACallBeforeTheCommit(): void
    {
        $draft = self::draft([self::gets('r1', 'members', 'ssn', 'covered')]);
        $after = DB::transaction(static fn () => Apply::of($draft, ['r1' => 1, 'r2' => null]));
        Cache::put('df-masking:caller-columns:v' . PolicyVersion::current() . ':role:1', [], 600);
        CallerColumns::forget();
        $this->assertTrue(self::live(1, 'members', 'ssn', 'restricted'), 'the old state is in the cache');
        $after();
        $this->assertFalse(self::live(1, 'members', 'ssn', 'restricted'));
    }

    public function testHeldAndColumnsThatAreNotThere(): void
    {
        $this->db()->table(Tables::COLUMN)->insert(['service_id' => 1, 'table_name' => 'members', 'column_name' => 'misc', 'verdict' => 'unsure', 'class' => null, 'tier' => null,
            'score' => 40, 'source' => 'detected', 'db_type' => 'varchar(40)', 'ordinal' => 9, 'scanned_at' => '2026-01-01 00:00:00']);
        $said = Check::of(self::draft([self::gets('r2', 'members', 'misc', 'held')]), self::NEW);
        $this->assertSame('held', array_column($said['new_roles'][0]['columns'], 'gets', 'column')['misc']);
        foreach ([self::gets('r1', 'members', 'nothing', 'real'), self::gets('r1', 'members', 'ssn', 'format:year_iso'), self::gets('r1', 'members', 'misc', 'covered')] as $row) {
            try {
                Check::of(self::draft([$row]), self::NEW);
                $this->fail(json_encode($row));
            } catch (BadRequestException $e) {
                $this->assertNotSame('', $e->getMessage());
            }
        }
    }

    /** A block that is there already is not one of the draft. */
    public function testBlocksAreThoseTheDraftMakes(): void
    {
        $draft = self::draft([self::gets('r1', 'members', 'ssn', 'covered')], ['r1' => [self::line('*', 3)]]);
        $this->assertSame(['r1'], array_column(Check::of($draft, self::NEW)['blocks'], 'role'));
        $this->db()->table('role_service_access')->where('role_id', 1)->update(['verb_mask' => 3]);
        Apply::of($draft, ['r1' => 1, 'r2' => null]);
        $this->assertSame([], Check::of($draft, self::NEW)['blocks']);
    }

    /** Several roles in one rehearsal; the public one takes one role as before. */
    public function testSeveralRolesAtOnce(): void
    {
        $none = (new RehearsalHandler())->draft([], [['id' => 1, 'access' => []], ['id' => 2, 'access' => []]]);
        $read = array_column($none['can_read']['columns'], null, 'id');
        $gets = static fn (string $id) => array_map(static fn (array $c): string => $c['id'] . ' ' . $c['then'], array_values(array_filter($read[$id]['callers'], static fn (array $c): bool => $c['kind'] === 'key')));
        $this->assertSame(['4 refused', '5 refused'], $gets('claims.members.ssn'));
        $one = (new RehearsalHandler())->rehearse(['role' => ['id' => 1, 'access' => []]]);
        $this->assertSame(['4 refused', '5 real'], (function () use ($one): array {
            $callers = array_filter(array_column($one['can_read']['columns'], null, 'id')['claims.members.ssn']['callers'], static fn (array $c): bool => $c['kind'] === 'key');
            $out = array_map(static fn (array $c): string => $c['id'] . ' ' . $c['then'], array_values($callers));
            sort($out);

            return $out;
        })());
    }

    /** A form of the caller's own is a change, though the column was masked before. */
    public function testAnotherForm(): void
    {
        (new CallersHandler())->patch(['changes' => [['kind' => 'key', 'id' => '4', 'values' => 'masked']]]);
        $said = Check::of(self::draft([self::gets('r1', 'members', 'email', 'format:redact')]), self::NEW);
        $column = array_column(array_column($said['rehearsal']['callers'], null, 'id')['4']['columns'], null, 'column')['email'];
        $this->assertSame(['masked', 'redact'], [$column['now']['values'], $column['then']['format']]);
        $this->assertNotSame('redact', $column['now']['format']);
    }
}
