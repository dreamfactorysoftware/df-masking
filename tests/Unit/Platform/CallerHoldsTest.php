<?php

namespace DreamFactory\Core\Masking\Tests\Unit\Platform;

use DreamFactory\Core\Exceptions\BadRequestException;
use DreamFactory\Core\Exceptions\ForbiddenException;
use DreamFactory\Core\Masking\Callers\ForKey;
use DreamFactory\Core\Masking\Callers\Gets;
use DreamFactory\Core\Masking\Callers\Reach;
use DreamFactory\Core\Masking\Resources\Handlers\AccessHandler;
use DreamFactory\Core\Masking\Resources\Handlers\CallersHandler;
use DreamFactory\Core\Masking\Resources\Handlers\ColumnHandler;
use DreamFactory\Core\Masking\Resources\Handlers\UndoHandler;
use DreamFactory\Core\Masking\Support\AccessRules;
use DreamFactory\Core\Masking\Support\CallerColumns;
use DreamFactory\Core\Masking\Support\RuleFeatures;
use DreamFactory\Core\Masking\Support\Subject;
use DreamFactory\Core\Masking\Support\Tables;
use DreamFactory\Core\Masking\Tests\TestCase;
use Illuminate\Support\Facades\Schema;

/** Columns held for a caller, and masked ones in a format of its own: PATCH, preview, undo, the log. */
final class CallerHoldsTest extends TestCase
{
    use ActsAsCaller;
    use CallersOfAnInstance {
        setUp as instance;
    }

    private const MISC = ['service' => 'claims', 'table' => 'members', 'column' => 'misc'];
    private const BORN = ['service' => 'claims', 'table' => 'members', 'column' => 'born'];
    private const NOTHING = ['values' => 'masked', 'format' => 'nothing'];
    private const SSN = ['service' => 'claims', 'table' => 'members', 'column' => 'ssn'];

    protected function setUp(): void
    {
        $this->instance();
        $row = static fn (string $name, string $type, string $verdict, ?string $class, ?string $tier, int $n, string $table = 'members') => [
            'service_id' => 1, 'table_name' => $table, 'column_name' => $name, 'verdict' => $verdict, 'class' => $class, 'tier' => $tier, 'score' => 0,
            'source' => 'detected', 'db_type' => $type, 'ordinal' => $n, 'scanned_at' => '2026-01-01 00:00:00',
        ];
        $this->db()->table(Tables::COLUMN)->insert([
            $row('misc', 'varchar(40)', 'clear', null, null, 5),
            $row('born', 'date', 'masked', 'date_of_birth', 'quasi', 6),
            $row('remark', 'text', 'review', 'free_text_pii', 'free_text', 7),
        ]);
        $this->forgetMemos();
    }

    private function send(array $payload): array
    {
        $answer = (new CallersHandler())->patch($payload);
        $this->forgetMemos();

        return $answer;
    }

    /** @param list<array> $columns */
    private function role(string $who, array $columns, array $more = []): array
    {
        return $this->send(['changes' => [['who' => $who, 'columns' => $columns] + $more]]);
    }

    private function form(string $who, string $column, string $table = 'members'): string
    {
        return (new Gets(AccessRules::stored(), new Reach()))->form(Subject::fromKey($who), CallerColumns::place(1, $table, $column));
    }

    private function log(): array
    {
        return $this->db()->table(Tables::ACTIVITY)->orderBy('id')->pluck('text')->all();
    }

    private function refusal(callable $do): BadRequestException
    {
        try {
            $do();
        } catch (BadRequestException $e) {
            return $e;
        }
        $this->fail('nothing was refused');
    }

    public function testFeatures(): void
    {
        $this->assertTrue(CallerColumns::storesHeld() && CallerColumns::storesFormat());
        if (interface_exists('DreamFactory\\Core\\System\\Contracts\\RulePart')) {
            $this->assertContains('hold', RuleFeatures::all());
            $this->assertContains('caller_format', RuleFeatures::all());
            $this->assertNotContains('real_for_hours', RuleFeatures::all());
        }
    }

    public function testAColumnHeldForARole(): void
    {
        $before = (new CallersHandler())->get();
        $answer = $this->role('role:1', [self::MISC + ['values' => 'held']]);
        $key = self::byId($answer)['key|4'];
        $this->assertSame([self::MISC + ['class' => null, 'values' => 'held', 'for_link' => false]], $key['exceptions']);
        $column = array_column(array_merge(...array_column($key['reads'], 'columns')), null, 'name')['misc'];
        $this->assertSame(['held', 'held', '***'], [$column['gets'], $column['format'], $column['example']]);
        $this->assertSame(['real', 'held'], [$this->form('role:2', 'misc'), $this->form('role:1:ai', 'misc')]);
        $this->assertContains('Dashboard now gets claims.members.misc held until somebody decides', $this->log());
        $this->assertSame(['real', 'held'], array_values(array_intersect_key(self::byId(['callers' => $answer['also_changed']])['person|2:1']['columns'][0], ['from' => 1, 'to' => 1])));

        $back = $this->send(['previous' => $answer['previous']]);
        $this->assertSame($before['version'], $back['version']);
        $this->assertSame('real', $this->form('role:1', 'misc'));
        $this->send(['previous' => $back['previous']]);
        $this->assertSame('held', $this->form('role:1', 'misc'));
    }

    public function testNullEndsItAndNeedsWhoMayGiveRealValues(): void
    {
        $this->role('role:1', [self::MISC + ['values' => 'held']]);
        $this->db()->table('user')->insert(['id' => 3, 'name' => 'Second', 'email' => 's@example.test', 'is_sys_admin' => true]);
        $this->designateRootAdmin(1);
        $this->actAs(3);
        try {
            $this->role('role:1', [self::MISC + ['values' => null]]);
            $this->fail('real values were given');
        } catch (ForbiddenException $e) {
        }
        $this->assertSame('held', $this->form('role:1', 'misc'));
        $this->role('role:2', [self::MISC + ['values' => 'held']]); // holding is open to every administrator
        $this->actAs(1);
        $this->role('role:1', [self::MISC + ['values' => null]]);
        $this->assertSame(['real', 'real'], [$this->form('role:1', 'misc'), $this->form('role:1:ai', 'misc')]);
    }

    public function testWhatCannotBeHeld(): void
    {
        $held = ['values' => 'held'];
        $this->assertSame('not_covered', $this->refusal(fn () => $this->role('role:1', [['service' => 'nowhere'] + self::MISC + $held]))->getContext()['code']);
        $this->db()->table(Tables::COLUMN)->where('column_name', 'misc')->update(['source' => 'admin']);
        $this->assertSame('decided', $this->refusal(fn () => $this->role('role:1', [self::MISC + $held]))->getContext()['code']);
        $this->db()->table(Tables::COLUMN)->where('column_name', 'misc')->update(['source' => 'detected']);
        $this->refusal(fn () => $this->role('admins', [self::MISC + $held]));
        $this->refusal(fn () => $this->send(['column' => self::MISC + $held]));
        $this->refusal(fn () => $this->send(['column' => self::BORN + ['values' => 'masked', 'format' => 'year']]));
        $this->assertStringContainsString('not marked as personal', $this->refusal(fn () => $this->role('role:1', [self::MISC + ['values' => 'masked']]))->getMessage());
        $this->assertSame(0, $this->db()->table(Tables::CALLER_COLUMN)->count());
    }

    public function testAColumnWithAKindIsMaskedInstead(): void
    {
        $this->role('role:1', [self::SSN + ['values' => 'held'], ['column' => 'remark'] + self::SSN + ['values' => 'held']]);
        $this->assertSame(['masked', 'held'], [$this->form('role:1', 'ssn'), $this->form('role:1', 'remark')]);
    }

    public function testDecidedLater(): void
    {
        $this->role('role:1', [self::MISC + ['values' => 'held']]);
        $columns = new ColumnHandler();
        $columns->decide('claims.members.misc', ['class' => 'person_name']);
        $this->forgetMemos();
        $this->assertSame(['masked', 'real'], [$this->form('role:1', 'misc'), $this->form('role:2', 'misc')]);
        $this->assertContains('claims.members.misc is not held any more for Analyst: masked by kind now', $this->log());

        $columns->decide('claims.members.misc', ['class' => null]);
        $this->forgetMemos();
        $this->assertSame('real', $this->form('role:1', 'misc'));
        $this->assertSame(0, $this->db()->table(Tables::CALLER_COLUMN)->count());
        $this->assertContains('claims.members.misc is not held any more for Analyst: not personal', $this->log());

        // Taking the decision back brings the hold back.
        $entry = (int)$this->db()->table(Tables::ACTIVITY)->where('kind', 'decision')->max('id');
        (new UndoHandler())->undo((string)$entry);
        $this->forgetMemos();
        $this->assertSame('masked', $this->form('role:1', 'misc'));
        $this->assertSame(['held'], $this->db()->table(Tables::CALLER_COLUMN)->pluck('gets')->all());
    }

    /** Chosen for one caller, it waits for nobody, and what is decided about the column does not end it. */
    public function testNothingOfAColumnOnPurpose(): void
    {
        $before = (new CallersHandler())->get();
        $this->role('role:1', [self::MISC + ['values' => 'held']]);
        $answer = $this->role('role:1', [self::MISC + self::NOTHING, ['column' => 'remark'] + self::MISC + self::NOTHING]);
        $this->assertSame(['format:nothing', 'format:nothing', 'format:nothing', 'real'], [$this->form('role:1', 'misc'), $this->form('role:1', 'remark'), $this->form('role:1:ai', 'misc'), $this->form('role:2', 'misc')]);
        $this->assertStringEndsWith(' not at all', (string)array_values(array_filter($this->log(), static fn (string $text): bool => str_contains($text, 'Dashboard now gets')))[1]);
        $key = self::byId($answer)['key|4'];
        $this->assertContains(self::MISC + ['class' => null, 'values' => 'masked', 'for_link' => false, 'format' => 'nothing'], $key['exceptions']);
        $columns = array_column(array_merge(...array_column($key['reads'], 'columns')), null, 'name');
        foreach (['misc', 'remark'] as $name) {
            $this->assertSame(['masked', 'nothing', '***', false], [$columns[$name]['gets'], $columns[$name]['format'], $columns[$name]['example'], $columns[$name]['waits']]);
        }

        // Undone, it is held again; done again, it is not.
        $back = $this->send(['previous' => $answer['previous']]);
        $this->assertSame('held', $this->form('role:1', 'misc'));
        $this->send(['previous' => $back['previous']]);

        $columns = new ColumnHandler();
        foreach ([['class' => 'person_name'], ['class' => null, 'reason' => 'Names of plans']] as $decision) {
            $columns->decide('claims.members.misc', $decision);
            $this->forgetMemos();
            $this->assertSame('format:nothing', $this->form('role:1', 'misc'));
        }
        $this->assertSame([], array_values(array_filter($this->log(), static fn (string $text): bool => str_contains($text, 'is not held any more'))));

        $columns->decide('claims.members.misc', ['class' => 'person_name']);
        $this->forgetMemos();
        $this->role('role:1', [self::MISC + ['values' => 'masked'], ['column' => 'remark'] + self::MISC + ['values' => null]]);
        $this->assertSame(['masked', 'real'], [$this->form('role:1', 'misc'), $this->form('role:1', 'remark')]);
        $this->assertNotNull($before['version']);
    }

    public function testNothingOnPurposeForNewKeys(): void
    {
        $this->send(['new_keys_columns' => [self::MISC + self::NOTHING]]);
        $this->db()->table('role')->insert(['id' => 9, 'name' => 'Made later']);
        $this->assertSame(['format:nothing', 'real'], [$this->form('role:9', 'misc'), $this->form('role:1', 'misc')]);
        $this->assertStringContainsString('not for everybody', $this->refusal(fn () => $this->send(['column' => self::MISC + self::NOTHING]))->getMessage());
    }

    public function testNewKeysOnly(): void
    {
        $was = (new CallersHandler())->get();
        $answer = $this->send(['new_keys_columns' => [self::MISC + ['values' => 'held'], self::BORN + ['values' => 'masked', 'format' => 'year_month']]]);
        $this->assertSame([], $answer['also_changed']);
        $this->assertSame(['held', 'masked'], array_column($answer['new_keys_columns'], 'values'));
        $this->assertSame('year_month', $answer['new_keys_columns'][1]['format']);
        foreach (['role:1', 'role:2', 'role:3', 'role:3:ai'] as $who) {
            $this->assertSame(['real', 'real'], [$this->form($who, 'misc'), $this->form($who, 'born')], $who);
        }
        $this->db()->table('role')->insert(['id' => 9, 'name' => 'Made later']);
        $this->assertSame(['held', 'format:year_month'], [$this->form('role:9', 'misc'), $this->form('role:9', 'born')]);

        // With a kind, whoever was there gets it as every column of that kind.
        $this->db()->table(Tables::COLUMN)->where('column_name', 'misc')->update(['verdict' => 'masked', 'class' => 'email', 'tier' => 'identity']);
        $this->send(['new_keys' => 'masked', 'changes' => [['who' => 'role:1', 'values' => 'masked']]]);
        $this->assertSame('masked', $this->form('role:1', 'misc'));
        $this->db()->table(Tables::COLUMN)->where('column_name', 'misc')->update(['verdict' => 'clear', 'class' => null, 'tier' => null]);

        $this->send(['new_keys_columns' => [self::MISC + ['values' => null], self::BORN + ['values' => null]]]);
        $this->assertSame(0, $this->db()->table(Tables::CALLER_COLUMN)->whereIn('gets', ['held', 'general'])->count());
        $this->assertSame(count($was['callers']), count((new CallersHandler())->get()['callers']));
    }

    public function testAFormatForOneRole(): void
    {
        $answer = $this->role('role:1', [self::BORN + ['values' => 'masked', 'format' => 'year_month']]);
        $this->assertSame([self::BORN + ['class' => 'date_of_birth', 'values' => 'masked', 'for_link' => false, 'format' => 'year_month']], self::byId($answer)['key|4']['exceptions']);
        $column = array_column(array_merge(...array_column(self::byId($answer)['key|4']['reads'], 'columns')), null, 'name')['born'];
        $this->assertSame(['masked', 'year_month', '2024-03'], [$column['gets'], $column['format'], $column['example']]);
        $this->assertContains('Dashboard now gets claims.members.born masked as year and month', $this->log());

        // Masked before, and otherwise now: that is a change as well.
        $answer = $this->role('role:1', [self::BORN + ['values' => 'masked', 'format' => 'redact']]);
        $this->assertSame(['from' => 'format:year_month', 'to' => 'format:redact'], array_intersect_key(self::byId(['callers' => $answer['also_changed']])['person|2:1']['columns'][0], ['from' => 1, 'to' => 1]));
        $answer = $this->send(['previous' => $answer['previous']]);
        $this->assertSame('format:year_month', $this->form('role:1', 'born'));
        // Without a format: as for everybody who gets it masked. As a whole masked, the form stays.
        $this->role('role:1', [self::BORN + ['values' => 'masked']]);
        $this->assertSame('masked', $this->form('role:1', 'born'));
        $this->role('role:1', [self::BORN + ['values' => 'masked', 'format' => 'year_month']], ['values' => 'masked']);
        $this->assertSame('format:year_month', $this->form('role:1', 'born'));
        $this->send(['changes' => [['who' => 'role:1', 'values' => 'masked']]]);
        $this->assertSame('format:year_month', $this->form('role:1', 'born'));
    }

    public function testFormatsThatAreRefused(): void
    {
        foreach ([[self::BORN, 'last9'], [self::SSN, 'year_month'], [self::MISC, 'redact']] as [$column, $format]) {
            $this->refusal(fn () => $this->role('role:1', [$column + ['values' => 'masked', 'format' => $format]]));
        }
        $this->refusal(fn () => $this->role('role:1', [self::BORN + ['values' => 'real', 'format' => 'year']]));
        $this->refusal(fn () => $this->role('role:1', [self::BORN + ['values' => 'held', 'format' => 'year']]));
        // AI sessions never see more than their role.
        $this->role('role:1', [self::BORN + ['values' => 'masked', 'format' => 'redact']]);
        $this->assertStringContainsString('more than its role', $this->refusal(fn () => $this->role('role:1:ai', [self::BORN + ['values' => 'masked', 'format' => 'year_month']]))->getMessage());
    }

    public function testLinkedKeysComeAlike(): void
    {
        $key = ['service' => 'claims', 'table' => 'members', 'column' => 'member_id'];
        $this->db()->table(Tables::COLUMN)->insert([
            'service_id' => 1, 'table_name' => 'members', 'column_name' => 'member_id', 'verdict' => 'clear', 'class' => null, 'tier' => null,
            'score' => 0, 'source' => 'detected', 'db_type' => 'int', 'ordinal' => 3, 'scanned_at' => '2026-01-01 00:00:00', 'key_kind' => 'primary',
        ]);
        $forms = fn (string $who): array => [$this->form($who, 'member_id'), $this->form($who, 'member_id', 'claims')];
        // claims.member_id has a kind: it is masked along.
        $answer = $this->role('role:1', [$key + ['values' => 'held']]);
        $this->assertSame(['held', 'masked'], $forms('role:1'));
        $gets = new Gets(AccessRules::stored(), new Reach());
        foreach (['members', 'claims'] as $table) {
            $this->assertSame('number', $gets->formatOf(Subject::role(1), CallerColumns::place(1, $table, 'member_id')), 'the same stand-in');
        }
        $this->send(['previous' => $answer['previous']]);
        $this->role('role:1', [$key + ['values' => 'held']], ['links' => 'keep']);
        $this->assertSame(['held', 'real'], $forms('role:1'));
        $this->role('role:1', [$key + ['values' => null]]);

        // Neither has a kind: both are held.
        $this->db()->table(Tables::COLUMN)->where('column_name', 'member_id')->update(['verdict' => 'clear', 'class' => null, 'tier' => null]);
        $this->role('role:1', [$key + ['values' => 'held']]);
        $this->assertSame(['held', 'held'], $forms('role:1'));
        // Nothing of either is one answer: they go on having the same stand-in.
        $both = [$key + self::NOTHING, ['table' => 'claims'] + $key + self::NOTHING];
        $this->role('role:1', $both);
        $this->assertSame(['format:nothing', 'format:nothing'], $forms('role:1'));
        $this->role('role:1', [$key + ['values' => null]]);
        $this->assertSame(['real', 'real'], $forms('role:1'));

        // A format for one of them would break the match.
        $this->db()->table(Tables::COLUMN)->where('column_name', 'member_id')->update(['verdict' => 'masked', 'class' => 'special_category', 'tier' => 'restricted']);
        $asked = [$key + ['values' => 'masked', 'format' => 'redact']];
        $this->assertStringContainsString('come alike', $this->refusal(fn () => $this->role('role:1', $asked))->getMessage());
        $this->role('role:1', $asked, ['links' => 'keep']);
        $this->assertSame(['format:redact', 'real'], $forms('role:1'));
    }

    public function testPreviewSaysItWithoutStoringIt(): void
    {
        $answer = (new CallersHandler())->preview(['changes' => [['who' => 'role:1', 'columns' => [self::MISC + ['values' => 'held'], self::BORN + ['values' => 'masked', 'format' => 'year_month']]]]]);
        $columns = array_column($answer['callers'][0]['columns'], null, 'column');
        $this->assertSame(['real', 'held', 'held', '***'], [$columns['misc']['now'], $columns['misc']['then'], $columns['misc']['format'], $columns['misc']['example']]);
        $this->assertSame(['real', 'masked', 'year_month', null, 'year_month'], array_map(static fn (string $n) => $columns['born'][$n], ['now', 'then', 'format', 'format_now', 'format_then']));
        $this->assertStringContainsString('***', $columns['misc']['masked_as']);
        $this->assertNotSame([], $columns['misc']['stops']);
        $this->assertFalse($answer['needs_super_admin']);
        $this->assertSame(0, $this->db()->table(Tables::CALLER_COLUMN)->count());
    }

    public function testARoleNobodyCallsWithYet(): void
    {
        $this->db()->table('role')->insert(['id' => 9, 'name' => 'Branch batch']);
        $this->db()->table('role_service_access')->insert(['role_id' => 9, 'service_id' => 1, 'component' => '_table/*', 'verb_mask' => 1, 'requestor_mask' => 1]);
        $answer = $this->role('role:9', [self::MISC + ['values' => 'held']]);
        $this->assertSame('held', $this->form('role:9', 'misc'));
        $this->assertNotContains('role', array_column($answer['callers'], 'kind'));
        $this->assertContains('Branch batch now gets claims.members.misc held until somebody decides', $this->log());
        $this->expectException(\DreamFactory\Core\Exceptions\NotFoundException::class);
        $this->role('role:77', [self::MISC + ['values' => 'held']]);
    }

    public function testInTheNameOfSomebodyWithoutASession(): void
    {
        $this->role('role:1', [self::MISC + ['values' => 'held']]);
        $this->actAs(null);
        $body = ['changes' => [['who' => 'role:1', 'columns' => [self::MISC + ['values' => null], self::BORN + ['values' => 'masked', 'format' => 'year']]]]];
        $answer = AccessHandler::locked(fn (): array => $this->db()->transaction(static fn (): array => (new CallersHandler())->apply($body, 'Dora Decider')));
        $this->forgetMemos();
        $this->assertNotNull($answer['previous']);
        $this->assertSame(['real', 'Dora Decider'], [$this->form('role:1', 'misc'), $this->db()->table(Tables::CALLER_COLUMN)->value('updated_by')]);
        $last = $this->db()->table(Tables::ACTIVITY)->orderByDesc('id')->first();
        $this->assertSame(['Dora Decider', null], [$last->actor, $last->actor_id]);
        // By hand the same needs a person who may.
        $this->expectException(ForbiddenException::class);
        $this->role('role:1', [self::SSN + ['values' => 'masked'], self::BORN + ['values' => 'real']]);
    }

    public function testWhatAReceiverOfAKeyIsTold(): void
    {
        $this->role('role:1', [self::MISC + ['values' => 'held'], self::SSN + ['values' => 'masked'], ['column' => 'remark'] + self::SSN + ['values' => 'masked']]);
        $tables = ['a' => ['service_id' => 1, 'service' => 'claims', 'table' => 'members'], 'b' => ['service_id' => 1, 'service' => 'claims', 'table' => 'claims'], 'c' => ['service_id' => 5, 'service' => 'files', 'table' => 'x']];
        $none = ['covered' => [], 'waiting' => [], 'held' => [], 'nothing' => []];
        $this->assertSame(['a' => ['covered' => ['ssn'], 'waiting' => ['remark', 'misc'], 'held' => ['misc'], 'nothing' => []], 'b' => $none, 'c' => $none], ForKey::of(1, $tables));
        // Decided for this role: nobody has to be waited for.
        $this->role('role:1', [self::MISC + self::NOTHING]);
        $this->assertSame(['covered' => ['ssn', 'misc'], 'waiting' => ['remark'], 'held' => [], 'nothing' => ['misc']], ForKey::of(1, $tables)['a']);
        // A number leaves nothing when it is covered; a key comes as another number, also where nothing of it was chosen.
        $more = ['service_id' => 1, 'table_name' => 'members', 'db_type' => 'integer', 'score' => 0, 'source' => 'detected', 'scanned_at' => '2026-01-01 00:00:00'];
        $this->db()->table(Tables::COLUMN)->insert([
            $more + ['column_name' => 'pay', 'verdict' => 'masked', 'class' => 'financial_personal', 'tier' => 'restricted', 'ordinal' => 8],
            $more + ['column_name' => 'plan_id', 'verdict' => 'clear', 'class' => null, 'tier' => null, 'ordinal' => 9],
        ]);
        $this->forgetMemos();
        $this->role('role:1', [['column' => 'pay', 'values' => 'masked'] + self::SSN, ['column' => 'plan_id'] + self::MISC + self::NOTHING]);
        $told = ForKey::of(1, $tables)['a'];
        $this->assertEqualsCanonicalizing(['ssn', 'misc', 'pay', 'plan_id'], $told['covered']);
        $this->assertEqualsCanonicalizing(['misc', 'pay'], $told['nothing']);
    }

    public function testGoingBackAVersion(): void
    {
        $migration = require dirname(__DIR__, 3) . '/database/migrations/2026_12_29_000001_dm_caller_column_format.php';
        $migration->up(); // again
        $this->role('role:1', [self::MISC + ['values' => 'held'], self::BORN + ['values' => 'masked', 'format' => 'year']]);
        try {
            $migration->down();
            $this->fail('went back');
        } catch (\RuntimeException $e) {
            $this->assertStringContainsString('1 columns are held and 1 have', $e->getMessage());
        }
        $this->role('role:1', [self::MISC + ['values' => null], self::BORN + ['values' => null]]);
        $migration->down();
        $migration->down();
        $this->forgetMemos();
        $this->assertFalse(Schema::hasColumn(Tables::CALLER_COLUMN, 'format'));
        $this->assertFalse(CallerColumns::storesHeld());
        $this->role('role:1', [self::SSN + ['values' => 'masked']]); // as before
        $this->assertSame('masked', $this->form('role:1', 'ssn'));
        $this->assertStringContainsString('migrat', $this->refusal(fn () => $this->role('role:1', [self::MISC + ['values' => 'held']]))->getMessage());
    }
}
