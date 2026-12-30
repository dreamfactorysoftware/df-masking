<?php

namespace DreamFactory\Core\Masking\Tests\Unit\Platform;

use DreamFactory\Core\Exceptions\ConflictResourceException;
use DreamFactory\Core\Masking\Baselines\State;
use DreamFactory\Core\Masking\Callers\Effects;
use DreamFactory\Core\Masking\Callers\Gets;
use DreamFactory\Core\Masking\Callers\LaterColumns;
use DreamFactory\Core\Masking\Callers\Reach;
use DreamFactory\Core\Masking\Drafts\Check;
use DreamFactory\Core\Masking\Resources\Handlers\ActivityHandler;
use DreamFactory\Core\Masking\Resources\Handlers\CallersHandler;
use DreamFactory\Core\Masking\Resources\Handlers\ColumnHandler;
use DreamFactory\Core\Masking\Resources\Handlers\RehearsalHandler;
use DreamFactory\Core\Masking\Resources\Handlers\UndoHandler;
use DreamFactory\Core\Masking\Scanner\ColumnWriter;
use DreamFactory\Core\Masking\Scanner\Examples;
use DreamFactory\Core\Masking\Scanner\ScanRunner;
use DreamFactory\Core\Masking\Support\AccessRules;
use DreamFactory\Core\Masking\Support\Activity;
use DreamFactory\Core\Masking\Support\CallerColumns;
use DreamFactory\Core\Masking\Support\Catalog;
use DreamFactory\Core\Masking\Support\Settings;
use DreamFactory\Core\Masking\Support\Subject;
use DreamFactory\Core\Masking\Support\Tables;
use DreamFactory\Core\Masking\Tests\TestCase;
use DreamFactory\Core\Masking\Tests\Unit\Scanner\FakeSqliteService;
use DreamFactory\Core\Masking\Tests\Unit\Scanner\Harness;
use DreamFactory\Core\System\Components\ChangeLog;
use DreamFactory\Core\System\Components\ChangeLogReport;
use DreamFactory\Core\System\Components\ChangeLogUndo;
use Illuminate\Container\Container;
use Illuminate\Database\SQLiteConnection;

/** A personal column that becomes known later, for callers whose other personal columns are all covered. */
final class LaterColumnsTest extends TestCase
{
    use ActsAsCaller;
    use CallersOfAnInstance;

    private const ALL = ['claims.member_id', 'members.email', 'members.ssn'];
    private const MEMBERS = ['members.email', 'members.ssn'];

    /** @param list<string> $columns */
    private function give(string $who, array $columns, string $gets = 'masked', array $more = []): void
    {
        $changes = array_map(static function (string $name) use ($gets, $more): array {
            [$table, $column] = explode('.', $name);

            return ['service' => 'claims', 'table' => $table, 'column' => $column, 'values' => $gets] + $more;
        }, $columns);
        (new CallersHandler())->patch(['changes' => [['who' => $who, 'columns' => $changes]]]);
        $this->forgetMemos();
    }

    /** @param array<string,array{0:string,1?:string}> $columns name => verdict and class */
    private function scan(string $table, array $columns, bool $whole = false, int $service = 1): void
    {
        $all = [];
        foreach ($columns as $name => $is) {
            [$verdict, $class] = $is + [1 => null];
            $all[$name] = [
                'db_type' => 'varchar(40)', 'ordinal' => 9, 'fingerprint' => str_repeat('a', 64), 'raw' => null, 'df_type' => 'string', 'name_only' => false,
                'result' => ['verdict' => $verdict, 'class' => $class, 'tier' => $class === null ? null : Catalog::tierOf($class), 'score' => $class === null ? 0 : 90, 'source' => 'detected',
                    'detected_class' => $class, 'detected_score' => 90, 'evidence' => ['total' => 90, 'threshold_mask' => 70, 'threshold_review' => 40, 'lines' => [], 'shapes' => []]],
            ];
        }
        (new ColumnWriter(new Examples()))->write($service, $table, $all, 'v1', $whole);
        $this->forgetMemos();
    }

    private function form(string $who, string $name, int $service = 1): string
    {
        return (new Gets(AccessRules::stored(), new Reach()))->form(Subject::fromKey($who), CallerColumns::place($service, ...explode('.', $name)));
    }

    /** @return array<string,array{0:string,1:?string}> column => gets and via */
    private function stored(string $who, string $table = 'members'): array
    {
        return $this->db()->table(Tables::CALLER_COLUMN)->where('who', $who)->where('table_name', $table)->orderBy('column_name')->get()
            ->mapWithKeys(static fn (object $r): array => [$r->column_name => [$r->gets, $r->via]])->all();
    }

    /** @return list<object> entries about columns the server covered or gave back, with their meta as `said` */
    private function told(): array
    {
        return $this->db()->table(Tables::ACTIVITY)->where('meta', 'like', '%"record":%')->orderBy('id')->get()
            ->each(static fn (object $r) => $r->said = json_decode($r->meta, true))->all();
    }

    private function undo(int $id): void
    {
        (new UndoHandler())->undo((string)$id);
        $this->forgetMemos();
    }

    public function testItIsCoveredLikeTheOthers(): void
    {
        $this->give('role:1', self::ALL);
        $this->scan('members', ['phone' => ['masked', 'phone']]);
        $this->assertSame(Gets::MASKED, $this->form('role:1', 'members.phone'));
        $this->assertSame(['masked', CallerColumns::BY_SERVER], $this->stored('role:1')['phone']);
        $this->assertSame([Gets::REAL, Gets::REAL], [$this->form('role:2', 'members.phone'), $this->form('role:3', 'members.phone')], 'nobody else is concerned');
        $this->assertSame([], $this->stored('role:2'));
    }

    public function testAColumnToReviewCounts(): void
    {
        $this->give('role:1', self::ALL);
        $this->scan('members', ['note' => ['review', 'free_text_pii'], 'plan' => ['clear']]);
        $this->assertNotSame(Gets::REAL, $this->form('role:1', 'members.note'));
        $this->assertArrayNotHasKey('plan', $this->stored('role:1'), 'a column without a kind stays as it is');
        $this->assertSame(Gets::REAL, $this->form('role:1', 'members.plan'));
    }

    public function testOneColumnAsStoredInAnyTableIsEnough(): void
    {
        $this->give('role:1', self::MEMBERS); // claims.member_id comes as it is stored
        $this->give('role:2', self::MEMBERS); // cannot read claims
        $this->scan('members', ['phone' => ['masked', 'phone']]);
        $this->assertSame([Gets::REAL, Gets::MASKED], [$this->form('role:1', 'members.phone'), $this->form('role:2', 'members.phone')]);
    }

    public function testAColumnThatWaitsForADecisionSaysNothing(): void
    {
        $this->give('role:1', self::ALL);
        $this->db()->table(Tables::COLUMN)->insert(['service_id' => 1, 'table_name' => 'members', 'column_name' => 'remark', 'db_type' => 'text',
            'class' => 'free_text_pii', 'tier' => Catalog::tierOf('free_text_pii'), 'verdict' => 'review', 'source' => 'detected', 'score' => 50, 'created_at' => now(), 'updated_at' => now()]);
        $this->forgetMemos();
        $this->assertSame(Gets::REAL, $this->form('role:1', 'members.remark'), 'nobody has decided about it, and it comes as it is stored');
        $this->scan('members', ['phone' => ['masked', 'phone']]);
        $this->assertSame(Gets::MASKED, $this->form('role:1', 'members.phone'));

        $this->give('role:1', ['members.remark'], 'real'); // now it is what somebody wants
        $this->scan('members', ['mobile' => ['masked', 'phone']]);
        $this->assertSame(Gets::REAL, $this->form('role:1', 'members.mobile'));
    }

    public function testHeldAndAFormatOfItsOwnCount(): void
    {
        $this->db()->table(Tables::COLUMN)->where('column_name', 'ssn')->update(['verdict' => 'review']);
        $this->give('role:2', ['members.ssn'], 'held');
        $this->give('role:2', ['members.email'], 'masked', ['format' => 'redact']);
        $this->assertNotSame([Gets::REAL, Gets::REAL], [$this->form('role:2', 'members.ssn'), $this->form('role:2', 'members.email')]);
        $this->scan('members', ['phone' => ['masked', 'phone']]);
        $this->assertSame(Gets::MASKED, $this->form('role:2', 'members.phone'));
    }

    public function testWithoutASettingOfItsOwnNothingChanges(): void
    {
        $this->scan('members', ['phone' => ['masked', 'phone']]);
        (new CallersHandler())->patch(['new_keys_columns' => array_map(static fn (string $c): array => ['service' => 'claims', 'table' => 'members', 'column' => $c, 'values' => 'masked'], ['email', 'ssn', 'phone'])]);
        $this->forgetMemos();
        $before = $this->db()->table(Tables::CALLER_COLUMN)->get()->all();
        $this->scan('members', ['fax' => ['masked', 'phone']]);
        $this->assertEquals($before, $this->db()->table(Tables::CALLER_COLUMN)->get()->all());
        $this->assertSame([], $this->told());
    }

    public function testACallerThatReadsNoneOfItIsNotConcerned(): void
    {
        $this->give('role:2', self::MEMBERS);
        $this->scan('claims', ['phone' => ['masked', 'phone']]);
        $this->assertSame([], $this->stored('role:2', 'claims'));
    }

    public function testWhatSomebodySettledStays(): void
    {
        $this->give('role:1', self::ALL);
        CallerColumns::store([], ['role:1' => [CallerColumns::place(1, 'members', 'phone') => CallerColumns::row('real')]], 'test');
        $this->forgetMemos();
        $this->scan('members', ['phone' => ['masked', 'phone'], 'fax' => ['masked', 'phone']]);
        $this->assertSame(['real', null], $this->stored('role:1')['phone']);
        $this->assertSame([Gets::REAL, Gets::REAL], [$this->form('role:1', 'members.phone'), $this->form('role:1', 'members.fax')], 'one comes as stored, so the other does');
    }

    public function testSeveralColumnsAndCallersAtOnce(): void
    {
        $this->give('role:1', self::ALL);
        $this->give('role:2', self::MEMBERS);
        $this->scan('members', ['phone' => ['masked', 'phone'], 'born' => ['masked', 'date_of_birth']]);
        foreach (['role:1', 'role:2'] as $who) {
            $this->assertSame([Gets::MASKED, Gets::MASKED], [$this->form($who, 'members.phone'), $this->form($who, 'members.born')], $who);
        }
        $actions = array_unique(array_map(static fn (object $r): string => $r->said['action'], $this->told()));
        $this->assertCount(2, $actions, 'each is a change of its own');
    }

    public function testAiSessions(): void
    {
        Settings::set(Settings::AI, 'same_as_admins');
        $this->give('role:1', self::ALL);
        $this->scan('members', ['phone' => ['masked', 'phone']]);
        $this->assertNotSame(Gets::REAL, $this->form('role:1:ai', 'members.phone'), 'covered with its role');
        $this->assertArrayNotHasKey('phone', $this->stored('role:1:ai'));
    }

    public function testAiSessionsWithColumnsOfTheirOwn(): void
    {
        (new CallersHandler())->patch(['changes' => [['who' => 'role:3:ai', 'values' => 'real']]]);
        $this->forgetMemos();
        $this->assertSame(Gets::REAL, $this->form('role:3:ai', 'members.email'));
        $this->give('role:3:ai', self::ALL);
        $this->scan('members', ['phone' => ['masked', 'phone']]);
        $this->assertSame([Gets::MASKED, Gets::REAL], [$this->form('role:3:ai', 'members.phone'), $this->form('role:3', 'members.phone')]);
        $this->assertSame('Claims assistant now gets claims.members.phone masked, as all other personal columns are covered', $this->told()[0]->text);
    }

    public function testInEveryMode(): void
    {
        $this->give('role:1', self::ALL);
        foreach (['off' => 'phone', 'preview' => 'mobile', 'on' => 'fax'] as $mode => $column) {
            Settings::set(Settings::MODE, $mode);
            $this->scan('members', [$column => ['masked', 'phone']]);
            $this->assertSame(Gets::MASKED, $this->form('role:1', "members.$column"), $mode);
        }
    }

    public function testItIsShownWithTheCaller(): void
    {
        $this->give('role:1', self::ALL);
        $this->scan('members', ['phone' => ['masked', 'phone']]);
        $dashboard = self::byId((new CallersHandler())->get())['key|4'];
        $exceptions = array_column($dashboard['exceptions'], null, 'column');
        $this->assertSame(['masked', CallerColumns::BY_SERVER], [$exceptions['phone']['values'], $exceptions['phone']['via']]);
        $this->assertArrayNotHasKey('via', $exceptions['email']);
        $this->assertSame('masked', array_column(array_column($dashboard['reads'], 'columns', 'table')['members'], 'gets', 'name')['phone']);

        // Somebody sets it: it is theirs.
        $this->give('role:1', ['members.phone'], 'masked', ['format' => 'redact']);
        $this->assertNull($this->stored('role:1')['phone'][1]);
    }

    public function testItIsRecordedWithTheReason(): void
    {
        $this->give('role:1', self::ALL);
        $this->scan('members', ['phone' => ['masked', 'phone']]);
        $told = $this->told();
        $this->assertContains('Dashboard now gets claims.members.phone masked, as all other personal columns are covered', array_column($told, 'text'));
        foreach ($told as $row) {
            $this->assertSame([Activity::SYSTEM, null, 'access', 'claims.members.phone', 'others_covered', 'masked'], [$row->actor, $row->actor_id, $row->kind, $row->target, $row->said['origin'], $row->said['values']]);
        }
        $entry = (new ActivityHandler())->list(null, null, null, 'true')['resource'][0];
        $this->assertSame('others_covered', $entry['origin']);
        $this->assertTrue($entry['undo']['possible']);
        $this->assertTrue($entry['undo']['needs_super_admin']);
    }

    public function testARoleNobodyHasIsNamedItself(): void
    {
        $this->db()->table('app')->where('role_id', 2)->delete();
        $this->give('role:2', self::MEMBERS);
        $this->scan('members', ['phone' => ['masked', 'phone']]);
        $this->assertSame(['Portal now gets claims.members.phone masked, as all other personal columns are covered', 'role', 'role:2'],
            [$this->told()[0]->text, $this->told()[0]->said['kind'], $this->told()[0]->said['id']]);
    }

    public function testTakenBackForExactlyThisCallerAndNotCoveredAgain(): void
    {
        $this->give('role:1', self::ALL);
        $this->give('role:2', self::MEMBERS);
        $this->scan('members', ['phone' => ['masked', 'phone']]);
        $portal = array_values(array_filter($this->told(), static fn (object $r): bool => $r->said['id'] === '5'))[0];
        $this->undo((int)$portal->id);
        $this->assertSame([Gets::MASKED, Gets::REAL], [$this->form('role:1', 'members.phone'), $this->form('role:2', 'members.phone')]);

        $columns = ['email' => ['masked', 'email'], 'ssn' => ['masked', 'national_id'], 'phone' => ['masked', 'phone']];
        $this->scan('members', $columns, true);
        $this->assertSame(Gets::REAL, $this->form('role:2', 'members.phone'), 'after a scan');
        $this->scan('members', array_diff_key($columns, ['phone' => 1]), true);
        $this->scan('members', $columns, true);
        $this->assertSame([Gets::MASKED, Gets::REAL], [$this->form('role:1', 'members.phone'), $this->form('role:2', 'members.phone')], 'when it was gone for a while');
        try {
            $this->undo((int)$portal->id);
            $this->fail('it was taken back twice');
        } catch (ConflictResourceException $e) {
            $this->assertSame('taken_back', $e->getContext()['reason']);
        }
    }

    public function testNothingLeftWhenItIsNotPersonal(): void
    {
        $this->give('role:1', self::ALL);
        $before = $this->stored('role:1');
        // Known by its name first, as at a call.
        $this->scan('members', ['remark' => ['review', 'free_text_pii']]);
        $this->db()->table(Tables::COLUMN)->where('column_name', 'remark')->update(['scanned_at' => null]);
        $this->assertArrayHasKey('remark', $this->stored('role:1'));
        $this->scan('members', ['remark' => ['clear']]);
        $this->assertSame($before, $this->stored('role:1'));
        $this->assertSame(Gets::REAL, $this->form('role:1', 'members.remark'));
        $told = array_values(array_filter($this->told(), static fn (object $r): bool => $r->said['values'] === 'real'));
        $this->assertSame(['Dashboard gets claims.members.remark as stored again, as it is not personal', 'scan'], [$told[0]->text, $told[0]->said['origin']]);
        $first = $this->told()[0];
        $this->expectException(ConflictResourceException::class);
        $this->undo((int)$first->id);
    }

    public function testASettingForNewKeysBesideIt(): void
    {
        $this->give('role:1', self::ALL);
        $place = CallerColumns::place(1, 'members', 'remark');
        CallerColumns::store([], ['new' => [$place => CallerColumns::row('held')], 'role:1' => [$place => CallerColumns::row('general')]], 'test');
        $this->forgetMemos();
        $this->scan('members', ['remark' => ['review', 'free_text_pii']]);
        $this->assertSame(['masked', CallerColumns::BY_SERVER], $this->stored('role:1')['remark']);
        $this->db()->table(Tables::COLUMN)->where('column_name', 'remark')->update(['scanned_at' => null]);
        $this->scan('members', ['remark' => ['clear']]);
        $this->assertSame(['general', null], $this->stored('role:1')['remark']);
        $this->assertSame(Gets::REAL, $this->form('role:1', 'members.remark'));
    }

    public function testRenamedRemovedAndAddedAgain(): void
    {
        $this->give('role:2', self::MEMBERS);
        $known = ['email' => ['masked', 'email'], 'ssn' => ['masked', 'national_id']];
        $this->scan('members', $known + ['phone' => ['masked', 'phone']], true);
        $this->scan('members', $known + ['phone_no' => ['masked', 'phone']], true);
        $this->assertSame(['email', 'phone_no', 'ssn'], array_keys($this->stored('role:2')), 'renamed');
        $covered = (int)$this->told()[0]->id;
        $this->scan('members', $known, true);
        $this->assertSame(['email', 'ssn'], array_keys($this->stored('role:2')), 'removed');
        try {
            $this->undo($covered);
            $this->fail('the column is gone');
        } catch (ConflictResourceException $e) {
            $this->assertSame('gone', $e->getContext()['reason']);
        }
        $this->scan('members', $known + ['phone' => ['masked', 'phone']], true);
        $this->assertSame(Gets::MASKED, $this->form('role:2', 'members.phone'), 'added again');

        // A renamed column that came as stored keeps the new one as stored.
        $this->give('role:2', ['members.phone'], 'real');
        $this->scan('members', $known + ['mobile' => ['masked', 'phone']], true);
        $this->assertSame(Gets::REAL, $this->form('role:2', 'members.mobile'));
    }

    public function testATableThatIsGone(): void
    {
        $this->give('role:1', self::ALL);
        $this->scan('visits', ['phone' => ['masked', 'phone']]);
        $this->assertSame(['phone'], array_keys($this->stored('role:1', 'visits')));
        ColumnWriter::deleteTablesExcept(1, ['claims', 'members']);
        $this->assertSame([], $this->stored('role:1', 'visits'));
        $this->assertCount(3, $this->db()->table(Tables::CALLER_COLUMN)->get());
    }

    public function testANewTableAndANewApi(): void
    {
        $this->db()->table('role_service_access')->insert(['role_id' => 1, 'service_id' => null, 'component' => '*', 'verb_mask' => 1, 'requestor_mask' => 1]);
        $this->give('role:1', self::ALL);
        $this->give('role:2', self::MEMBERS);
        $this->scan('visits', ['doctor' => ['masked', 'person_name'], 'phone' => ['masked', 'phone']], true);
        $this->db()->table('service')->insert(['id' => 2, 'name' => 'billing', 'label' => 'Billing', 'type' => 'sqlite']);
        \DreamFactory\Core\Masking\Support\PolicyVersion::bump(); // as saving a service does
        $this->scan('payers', ['iban' => ['masked', 'bank_account']], true, 2);
        $this->scan('banks', ['email' => ['masked', 'email']], true, 2);
        $this->assertSame([Gets::MASKED, Gets::MASKED], [$this->form('role:1', 'visits.doctor'), $this->form('role:1', 'visits.phone')]);
        $this->assertSame([Gets::MASKED, Gets::MASKED], [$this->form('role:1', 'payers.iban', 2), $this->form('role:1', 'banks.email', 2)]);
        $this->assertSame(['email', 'ssn'], $this->db()->table(Tables::CALLER_COLUMN)->where('who', 'role:2')->orderBy('column_name')->pluck('column_name')->all());
    }

    public function testColumnsKnownBeforeStayAsTheyAre(): void
    {
        $migration = require dirname(__DIR__, 3) . '/database/migrations/2026_12_29_000003_dm_later_columns.php';
        $migration->down();
        $this->forgetMemos();
        CallerColumns::forget();
        $this->assertFalse(LaterColumns::available());
        $this->give('role:1', self::ALL);
        $this->scan('members', ['phone' => ['masked', 'phone'], 'plan' => ['clear'], 'city' => ['clear']]);
        $this->assertSame(Gets::REAL, $this->form('role:1', 'members.phone'), 'before the migration');
        $this->give('role:1', ['members.phone']);

        $migration->up();
        $this->forgetMemos();
        CallerColumns::forget();
        $this->assertTrue(LaterColumns::available());
        $before = $this->stored('role:1');
        $this->scan('members', ['phone' => ['masked', 'phone'], 'plan' => ['masked', 'username'], 'city' => ['clear']]);
        (new ColumnHandler())->decide('claims.members.city', ['class' => 'postal_code']);
        $this->forgetMemos();
        $this->assertSame($before, $this->stored('role:1'));
        $since = Settings::get(LaterColumns::SINCE);
        $migration->up();
        $this->assertSame($since, Settings::get(LaterColumns::SINCE), 'running it again moves nothing');
    }

    public function testAColumnThatALaterScanRecognizes(): void
    {
        $this->give('role:1', self::ALL);
        $this->scan('members', ['ssn_last4' => ['clear']]);
        $this->forgetMemos();
        $this->assertSame([Gets::REAL, Gets::REAL], [$this->form('role:1', 'members.ssn_last4'), $this->form('role:2', 'members.ssn_last4')], 'until a scan recognizes it');
        $this->scan('members', ['ssn_last4' => ['masked', 'national_id']]);
        $this->assertSame(['masked', CallerColumns::BY_SERVER], $this->stored('role:1')['ssn_last4'], 'like the others of this caller');
        $this->assertSame([Gets::MASKED, Gets::REAL], [$this->form('role:1', 'members.ssn_last4'), $this->form('role:2', 'members.ssn_last4')]);
    }

    public function testAColumnKnownBeforeThatALaterScanRecognizes(): void
    {
        $this->scan('members', ['ssn_last4' => ['clear']]);
        Settings::set(LaterColumns::SINCE, (int)$this->db()->table(Tables::COLUMN)->max('id'));
        $this->forgetMemos();
        $this->give('role:1', self::ALL);
        $this->scan('members', ['ssn_last4' => ['masked', 'national_id']]);
        $this->assertArrayNotHasKey('ssn_last4', $this->stored('role:1'));
        $this->assertSame(Gets::REAL, $this->form('role:1', 'members.ssn_last4'), 'this caller gets what it got');
    }

    public function testAKindThatIsGivenLater(): void
    {
        $this->give('role:1', self::ALL);
        $this->give('role:2', self::MEMBERS);
        $this->scan('members', ['city' => ['clear'], 'code' => ['clear'], 'plan' => ['clear']]);
        $this->assertSame(Gets::REAL, $this->form('role:1', 'members.city'));
        (new ColumnHandler())->decide('claims.members.city', ['class' => 'postal_code']);
        $this->forgetMemos();
        (new ColumnHandler())->decideMany(['ids' => ['claims.members.code', 'claims.members.plan'], 'class' => 'username']);
        $this->forgetMemos();
        foreach (['city', 'code', 'plan'] as $column) {
            $this->assertSame([Gets::MASKED, Gets::MASKED], [$this->form('role:1', "members.$column"), $this->form('role:2', "members.$column")], $column);
        }

        // Taking the decision back, or another one, ends it.
        (new ColumnHandler())->decide('claims.members.city', ['undecided' => true]);
        $this->forgetMemos();
        (new ColumnHandler())->decide('claims.members.code', ['class' => null]);
        $this->forgetMemos();
        $decided = $this->db()->table(Tables::ACTIVITY)->where('text', 'like', 'Set the class of 2 columns%')->value('id');
        $this->assertSame(['email', 'plan', 'ssn'], array_keys($this->stored('role:1')));
        $this->assertNotNull($decided);
        $this->assertSame([Gets::REAL, Gets::REAL], [$this->form('role:1', 'members.city'), $this->form('role:1', 'members.code')]);
    }

    public function testADecisionThatIsTakenBack(): void
    {
        $this->give('role:1', self::ALL);
        $this->scan('members', ['city' => ['clear']]);
        (new ColumnHandler())->decide('claims.members.city', ['class' => 'postal_code']);
        $this->forgetMemos();
        $entry = (int)$this->db()->table(Tables::ACTIVITY)->where('kind', 'decision')->max('id');
        $this->undo($entry);
        $this->assertSame(['email', 'ssn'], array_keys($this->stored('role:1')));
        $back = (int)$this->db()->table(Tables::ACTIVITY)->where('kind', 'decision')->max('id');
        $this->undo($back);
        $this->assertSame(['masked', CallerColumns::BY_SERVER], $this->stored('role:1')['city']);
    }

    public function testAKindByADetectionRule(): void
    {
        $this->give('role:1', self::ALL);
        $this->scan('members', ['branch' => ['clear']]);
        $this->db()->table(Tables::RULE)->insert(['match' => 'name', 'pattern' => '^branch$', 'class' => 'username', 'source' => 'admin', 'created_at' => now(), 'updated_at' => now()]);
        $this->assertSame(1, (new ScanRunner())->reevaluateRules());
        $this->forgetMemos();
        $this->assertSame(['masked', CallerColumns::BY_SERVER], $this->stored('role:1')['branch']);
    }

    public function testARehearsalSaysTheSame(): void
    {
        $this->give('role:1', self::ALL);
        $this->scan('members', ['city' => ['clear']]);
        $read = static function (array $answer): array {
            $column = array_column($answer['can_read']['columns'], null, 'column')['city'];

            return array_column($column['callers'], 'then', 'name');
        };
        $said = $read((new RehearsalHandler())->rehearse(['columns' => [['service' => 'claims', 'table' => 'members', 'column' => 'city', 'class' => 'postal_code']]]));
        $this->assertSame(['masked', 'real'], [$said['Dashboard'], $said['Portal key']]);
        $this->assertArrayNotHasKey('city', $this->stored('role:1'), 'nothing is stored');
        (new ColumnHandler())->decide('claims.members.city', ['class' => 'postal_code']);
        $this->forgetMemos();
        $this->assertSame([Gets::MASKED, Gets::REAL], [$this->form('role:1', 'members.city'), $this->form('role:2', 'members.city')]);
    }

    public function testADraftAndTheReportKnowIt(): void
    {
        $this->give('role:1', self::ALL);
        $seen = fn (): string => Check::of(['name' => 'x', 'brief' => true, 'data' => [], 'rights' => [], 'roles' => [['ref' => 'r1', 'id' => 1, 'name' => null]]], ['r1' => 1])['seen'];
        $before = $seen();
        $this->scan('members', ['phone' => ['masked', 'phone']]);
        $this->assertNotSame($before, $seen(), 'a draft is looked at again');
        $this->assertSame([], State::realColumnsWith(AccessRules::stored(), new Reach()));
        $this->undo((int)$this->told()[0]->id);
        $this->assertSame(1, State::realColumnsWith(AccessRules::stored(), new Reach())['role:1']['columns']);
    }

    /** @param list<array{0:string,1:string,2:string}> $data table, column and what the role gets */
    private static function draftFor(array $data, ?int $id = 1, array $rights = []): array
    {
        return ['name' => 'x', 'rights' => $rights, 'roles' => [['ref' => 'r1', 'id' => $id, 'name' => $id === null ? 'Branch batch' : null]],
            'data' => array_map(static fn (array $one): array => ['role' => 'r1', 'service' => 'claims', 'table' => $one[0], 'column' => $one[1], 'gets' => $one[2], 'why' => null, 'until' => null], $data)];
    }

    public function testADraftSaysWhatComesOfLaterColumns(): void
    {
        $all = [['claims', 'member_id', 'covered'], ['members', 'email', 'covered'], ['members', 'ssn', 'covered']];
        $later = static fn (array $data): array => Check::of(self::draftFor($data), ['r1' => 1])['later'];
        $this->assertSame([['role' => 'r1', 'gets' => 'covered', 'like' => null]], $later($all));
        $some = $later(array_slice($all, 1));
        $this->assertSame('real', $some[0]['gets'], 'a column of another table is enough');
        $this->assertSame(['service' => 'claims', 'table' => 'claims', 'column' => 'member_id'], $some[0]['like']);
        $this->assertSame('real', $later([])[0]['gets']);

        $this->give('role:1', self::ALL);
        $this->assertSame('covered', $later([])[0]['gets'], 'what is stored already counts');
        $this->assertSame('real', $later([['members', 'email', 'real']])[0]['gets']);
        $this->scan('members', ['phone' => ['masked', 'phone']]);
        $this->assertSame(Gets::MASKED, $this->form('role:1', 'members.phone'), 'and so it comes');
    }

    public function testADraftOfANewRoleSaysIt(): void
    {
        $line = ['service_id' => 1, 'component' => '_table/members', 'verb_mask' => 1, 'requestor_mask' => 1, 'filters' => [], 'filter_op' => 'AND'];
        $later = static fn (array $data, array $rights): array => Check::of(self::draftFor($data, null, ['r1' => $rights]), ['r1' => null])['later'];
        $this->assertSame('covered', $later([['members', 'email', 'covered'], ['members', 'ssn', 'covered']], [$line])[0]['gets']);
        $this->assertSame('real', $later([['members', 'email', 'covered']], [$line])[0]['gets']);
        $this->assertSame([], $later([], []), 'it reads nothing personal');
    }

    public function testADraftSaysWhatMaskingInGeneralDoes(): void
    {
        Settings::set(Settings::MODE, 'on');
        $this->forgetMemos();
        $this->assertSame([['role' => 'r1', 'gets' => 'covered', 'like' => null]], Check::of(self::draftFor([], 2), ['r1' => 2])['later']);
    }

    public function testADraftIsSilentWithoutTheMigration(): void
    {
        Settings::set(LaterColumns::SINCE, null);
        $this->forgetMemos();
        $this->assertArrayNotHasKey('later', Check::of(self::draftFor([]), ['r1' => 1]));
    }

    public function testADeletedRole(): void
    {
        $this->give('role:1', self::ALL);
        $this->give('role:2', self::MEMBERS);
        $this->db()->table('app')->where('role_id', 1)->delete();
        $this->db()->table('user_to_app_to_role')->delete();
        $this->db()->table('role')->where('id', 1)->delete();
        $this->scan('members', ['phone' => ['masked', 'phone']]);
        $this->assertSame([[], 'masked'], [array_intersect_key($this->stored('role:1'), ['phone' => 1]), $this->stored('role:2')['phone'][0]]);
        $told = (int)$this->told()[0]->id;
        $this->db()->table('role')->where('id', 2)->delete();
        CallerColumns::forgetRole(2);
        $this->forgetMemos();
        $this->expectException(ConflictResourceException::class);
        $this->undo($told);
    }

    public function testTheOtherOneOfTwoAtTheSameTime(): void
    {
        $this->give('role:1', self::ALL);
        $this->scan('members', ['phone' => ['masked', 'phone']]);
        $rows = $this->db()->table(Tables::CALLER_COLUMN)->count();
        $what = LaterColumns::follow([CallerColumns::place(1, 'members', 'phone')]);
        $this->assertSame(['covered' => [], 'ended' => []], $what);
        $this->assertSame($rows, $this->db()->table(Tables::CALLER_COLUMN)->count());
        // Settled between looking and storing.
        $store = new \ReflectionMethod(LaterColumns::class, 'store');
        $this->give('role:1', ['members.phone'], 'real');
        $this->assertFalse($store->invoke(null, 'role:1', CallerColumns::place(1, 'members', 'phone')));
        $this->assertSame(['real', null], $this->stored('role:1')['phone']);
    }

    public function testSomebodyWantsItAsStored(): void
    {
        $this->give('role:2', self::MEMBERS);
        $known = ['email' => ['masked', 'email'], 'ssn' => ['masked', 'national_id']];
        $this->scan('members', $known + ['phone' => ['masked', 'phone']], true);
        $this->give('role:2', ['members.phone'], 'real');
        $this->give('role:2', ['members.phone'], 'real');
        $this->assertSame(['real', null], $this->stored('role:2')['phone']);
        $this->scan('members', $known, true);
        $this->scan('members', $known + ['phone' => ['masked', 'phone']], true);
        $this->assertSame(Gets::REAL, $this->form('role:2', 'members.phone'));
    }

    /** Whole scans of the database: the first one with a new column, and the next. */
    public function testAWholeScan(): void
    {
        $rows = [];
        for ($i = 1; $i <= 40; $i++) {
            $rows[] = ['id' => $i, 'email' => "person$i@example.test", 'plan' => 'P' . $i % 3];
        }
        $pdo = Harness::sqlite(['CREATE TABLE members (id integer primary key, email varchar(80), plan varchar(10))'], ['members' => $rows]);
        $service = new FakeSqliteService('claims', new SQLiteConnection($pdo));
        $this->app->instance('df.service', new class ($this->app->make('df.service'), $service) {
            public function __construct(private object $base, private object $service)
            {
            }

            public function getService(string $name): object
            {
                return $this->service;
            }

            public function getServiceType(string $type): object
            {
                return $this->base->getServiceType($type);
            }
        });
        $scan = function (): void {
            $this->assertSame('done', (new ScanRunner())->run('claims')['status']);
            $this->forgetMemos();
        };
        $this->db()->table(Tables::COLUMN)->delete();
        $scan();
        $this->give('role:1', ['members.email']);
        $pdo->exec('ALTER TABLE members ADD COLUMN phone varchar(20)');
        $scan();
        $this->assertSame(['email' => ['masked', null], 'phone' => ['masked', CallerColumns::BY_SERVER]], $this->stored('role:1'));
        $told = $this->told();
        $scan();
        $this->assertEquals($told, $this->told());
        $this->undo((int)$told[0]->id);
        $scan();
        $this->assertSame([Gets::REAL, Gets::MASKED], [$this->form('role:1', 'members.phone'), $this->form('role:1', 'members.email')]);
    }

    public function testKeysThatLinkTables(): void
    {
        $this->give('role:1', self::ALL);
        $this->scan('visits', ['member_id' => ['masked', 'username'], 'id' => ['clear']]);
        $this->assertSame(['member_id' => ['masked', CallerColumns::BY_SERVER]], $this->stored('role:1', 'visits'), 'only what is personal itself');
        $gets = new Gets(AccessRules::stored(), $reach = new Reach());
        $at = CallerColumns::place(1, 'visits', 'member_id');
        $this->assertSame($gets->formatFor($at, Gets::MASKED), $gets->formatOf(Subject::role(1), $at), 'as for everybody who gets it masked');
    }

    /** What a person changes in the same request does not tell of it a second time. */
    public function testTheChangeLogHasOneEntryForEachCaller(): void
    {
        $this->withChangeLog(function (): void {
            $this->give('role:1', self::ALL);
            $this->give('role:2', self::MEMBERS);
            ChangeLog::flush();
            $this->db()->table(ChangeLog::TABLE)->delete();
            $before = Effects::capture();
            $this->scan('members', ['phone' => ['masked', 'phone']]);
            $this->assertSame([], Effects::changes($before));
            ChangeLog::flush();
            $entries = ChangeLogUndo::withUndo(array_map([ChangeLogReport::class, 'entry'], $this->db()->table(ChangeLog::TABLE)->orderBy('id')->get()->all()));
            $this->assertCount(2, $entries);
            [$dashboard, $portal] = $entries;
            $this->assertSame(['masking', 'others_covered', 'claims.members.phone'], [$portal['type'], $portal['origin'], $portal['name']]);
            $line = array_column($portal['changes'], null, 'id')['key:5 claims.members.phone'];
            $this->assertSame(['caller_column', 'real', 'masked', 'Portal key'], [$line['field'], $line['old']['values'], $line['new']['values'], $line['new']['caller']]);
            $this->assertNotSame($dashboard['action_id'], $portal['action_id']);
            $this->assertSame([true, true], [$dashboard['undo']['possible'], $portal['undo']['possible']]);

            ChangeLogUndo::undo((int)$portal['id'], function (string $resource): void {
                $this->undo((int)explode('/', $resource)[2]);
            });
            $this->assertSame([Gets::MASKED, Gets::REAL], [$this->form('role:1', 'members.phone'), $this->form('role:2', 'members.phone')]);
        });
    }

    private function withChangeLog(\Closure $do): void
    {
        $app = new class ($this->app) extends Container {
            public function __construct(private Container $base)
            {
            }

            public function runningInConsole(): bool
            {
                return false;
            }

            public function runningUnitTests(): bool
            {
                return true;
            }

            public function make($abstract, array $parameters = [])
            {
                return $this->base->make($abstract, $parameters);
            }

            public function bound($abstract)
            {
                return $this->base->bound($abstract);
            }
        };
        $file = (new \ReflectionClass(ChangeLog::class))->getFileName();
        foreach (glob(dirname($file, 3) . '/database/migrations/*change_log*.php') as $migration) {
            (require $migration)->up();
        }
        ChangeLog::reset();
        Container::setInstance($app);
        try {
            $do();
        } finally {
            ChangeLog::reset();
            Container::setInstance($this->app);
        }
    }
}
