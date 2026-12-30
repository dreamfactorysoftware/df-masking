<?php

namespace DreamFactory\Core\Masking\Tests\Unit\Platform;

use DreamFactory\Core\Exceptions\BadRequestException;
use DreamFactory\Core\Exceptions\ForbiddenException;
use DreamFactory\Core\Masking\Resources\Handlers\ColumnHandler;
use DreamFactory\Core\Masking\Resources\Handlers\OverviewHandler;
use DreamFactory\Core\Masking\Scanner\ColumnWriter;
use DreamFactory\Core\Masking\Scanner\Examples;
use DreamFactory\Core\Masking\Scanner\ScanVerdict;
use DreamFactory\Core\Masking\Support\Catalog;
use DreamFactory\Core\Masking\Support\Coverage;
use DreamFactory\Core\Masking\Support\PolicyVersion;
use DreamFactory\Core\Masking\Support\ReasonNeeded;
use DreamFactory\Core\Masking\Support\Tables;
use DreamFactory\Core\Masking\Tests\TestCase;
use Illuminate\Support\Facades\Schema;
use PHPUnit\Framework\Attributes\DataProvider;

/** A person's decision about a column: its reason, and taking it back. */
final class ColumnDecisionTest extends TestCase
{
    use ActsAsCaller;

    private int $service;

    protected function setUp(): void
    {
        parent::setUp();
        $this->bootHarness();
        $this->db()->table('user')->insert([
            ['id' => 1, 'name' => 'Alex Admin', 'email' => 'k@example.com', 'is_sys_admin' => true],
            ['id' => 2, 'name' => 'Priya Shah', 'email' => 'p@example.com', 'is_sys_admin' => true],
        ]);
        $this->service = (int)$this->db()->table('service')->insertGetId(['name' => 'crm', 'type' => 'sqlite', 'is_active' => true]);
        // DreamFactory's service manager, as far as Support\Coverage asks it.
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
        Coverage::forget();
        $this->actAs(1);
    }

    private function scan(string $verdict, ?string $class, int $score, array $lines = [], string $column = 'email', array $result = []): void
    {
        (new ColumnWriter(new Examples()))->write($this->service, 'contacts', [$column => [
            'db_type' => 'text', 'ordinal' => 1, 'fingerprint' => str_repeat('a', 64), 'raw' => null, 'df_type' => 'string', 'name_only' => false,
            'result' => $result + [
                'verdict' => $verdict, 'class' => $class, 'tier' => $class ? Catalog::tierOf($class) : null, 'score' => $score,
                'source' => 'detected', 'detected_class' => $class, 'detected_score' => $score,
                'evidence' => ['total' => $score, 'threshold_mask' => 70, 'threshold_review' => 40, 'lines' => $lines, 'shapes' => []],
            ],
        ]], 'v1');
    }

    private function decide(array $payload, string $column = 'email'): array
    {
        return (new ColumnHandler())->decide("crm.contacts.$column", $payload);
    }

    private function row(string $column = 'email'): object
    {
        return $this->db()->table(Tables::COLUMN)->where('column_name', $column)->first();
    }

    private function activity(): array
    {
        return $this->db()->table(Tables::ACTIVITY)->orderBy('id')->get()
            ->map(fn ($r) => [$r->kind, $r->text, $r->target, array_diff_key((array)json_decode((string)$r->meta, true), ['undo' => 1, 'trace' => 1, 'origin' => 1])])->all();
    }

    public static function verdicts(): array
    {
        return [
            'masked, then not sensitive' => ['masked', 'email', 100, null],
            'masked, then another class' => ['masked', 'email', 100, 'phone'],
            'to review, then not sensitive' => ['review', 'person_name', 55, null],
            'clear, then masked' => ['clear', null, 0, 'email'],
        ];
    }

    #[DataProvider('verdicts')]
    public function testUndecidedLeadsBackToTheScansVerdict(string $verdict, ?string $class, int $score, ?string $decision): void
    {
        $this->scan($verdict, $class, $score);
        $before = (array)$this->row();
        $this->decide(['class' => $decision]);
        $this->assertSame('admin', $this->row()->source);
        $version = PolicyVersion::current();

        $wire = $this->decide(['undecided' => true]);

        $this->assertSame([$verdict, $class, $score, 'detected', null, null, null],
            [$wire['verdict'], $wire['class'], $wire['confidence'], $wire['source'], $wire['decided_by'], $wire['decided_at'], $wire['reason']]);
        $after = (array)$this->row();
        unset($before['updated_at'], $after['updated_at']);
        $this->assertEquals($before, $after, 'the row is what it was');
        $this->assertNotSame($version, PolicyVersion::current(), 'takes effect at once');

        $activity = $this->activity();
        $this->assertCount(2, $activity);
        $this->assertSame('decision', $activity[1][0]);
        $this->assertStringStartsWith('Took the decision back. The scan says: ', $activity[1][1]);
        $this->assertSame('crm.contacts.email', $activity[1][2]);
        $this->assertSame(['from' => $decision, 'to' => $class, 'undecided' => true, 'verdict' => $verdict], $activity[1][3]);

        $this->decide(['undecided' => true]);
        $this->assertCount(2, $this->activity(), 'a column without a decision stays as it is');
    }

    public function testASecondDecisionKeepsTheScansVerdict(): void
    {
        $this->scan('masked', 'email', 100);
        $this->decide(['class' => 'phone']);
        $this->decide(['class' => null]);
        $this->assertSame(['masked', 'email'], array_slice(array_values($this->decide(['undecided' => true])), 5, 2));
    }

    public function testALaterScanKeepsWhatWouldBeWithoutTheDecision(): void
    {
        $this->scan('clear', null, 0);
        $this->decide(['class' => null, 'reason' => 'Test data']);
        $this->scan('masked', 'email', 100);
        $this->assertSame(['clear', 'Test data'], [$this->row()->verdict, $this->row()->decided_reason]);
        $this->assertSame('masked', ScanVerdict::read($this->row()->scan_result)['verdict']);

        // Scans only add masking on their own; that holds beside a decision too.
        $this->scan('clear', null, 10);
        $wire = $this->decide(['undecided' => true]);
        $this->assertSame(['masked', 'email'], [$wire['verdict'], $wire['class']]);
        $this->assertStringContainsString(ColumnWriter::KEPT_PREFIX, (string)$this->row()->evidence);
    }

    /** @return array<string,array{0:list<array>,1:array,2:array}> decisions before the scan, one while it writes, the row after both */
    public static function whileAScanWrites(): array
    {
        return [
            'decided' => [[], ['class' => null], ['admin', 'clear', null]],
            'decided differently' => [[['class' => null]], ['class' => 'phone'], ['admin', 'masked', 'phone']],
            'taken back' => [[['class' => null]], ['undecided' => true], ['detected', 'masked', 'email']],
        ];
    }

    #[DataProvider('whileAScanWrites')]
    public function testADecisionMadeWhileAScanWritesStays(array $before, array $during, array $expected): void
    {
        $this->scan('masked', 'email', 100);
        foreach ($before as $payload) {
            $this->decide($payload);
        }
        $done = false;
        $this->db()->listen(function ($query) use (&$done, $during): void {
            // Right after the scan has read the rows of the table.
            if (!$done && str_starts_with($query->sql, 'select') && str_contains($query->sql, 'scan_result')) {
                $done = true;
                $this->decide($during);
            }
        });
        $this->scan('masked', 'email', 100);
        $this->assertTrue($done);
        $row = $this->row();
        $this->assertSame($expected, [$row->source, $row->verdict, $row->class]);
    }

    public function testARuleAddedSinceTheDecisionApplies(): void
    {
        $this->scan('clear', null, 0);
        $this->decide(['class' => null]);
        $this->db()->table(Tables::RULE)->insert(['match' => 'name', 'pattern' => '^email$', 'class' => 'email', 'source' => 'custom']);
        $wire = $this->decide(['undecided' => true]);
        $this->assertSame(['masked', 'email', 'detected'], [$wire['verdict'], $wire['class'], $wire['source']]);
        $this->assertSame('rule', $this->row()->source);
    }

    /** Decisions made before the package stored the scan's verdict beside them. */
    public static function olderDecisions(): array
    {
        $kept = [['points' => 0, 'kind' => 'context', 'text' => ColumnWriter::KEPT_PREFIX . ' x']];

        return [
            'masked' => ['masked', 'email', 100, [], 'masked', 'email'],
            'to review' => ['review', 'person_name', 55, [], 'review', 'person_name'],
            'clear' => ['clear', null, 10, [], 'clear', null],
            'kept from an earlier scan' => ['clear', null, 10, $kept, 'review', null],
        ];
    }

    #[DataProvider('olderDecisions')]
    public function testOlderDecisionsFollowTheEvidence(string $verdict, ?string $class, int $score, array $lines, string $expected, ?string $expectedClass): void
    {
        $this->scan($verdict, $class, $score, $lines);
        $this->db()->table(Tables::COLUMN)->update(['source' => 'admin', 'verdict' => 'clear', 'class' => null, 'tier' => null, 'decided_by' => 'Alex Admin']);
        $wire = $this->decide(['undecided' => true]);
        $this->assertSame([$expected, $expectedClass, null], [$wire['verdict'], $wire['class'], $wire['decided_by']]);
    }

    public function testReasonIsStoredReturnedAndLogged(): void
    {
        $this->scan('masked', 'email', 100);
        $wire = $this->decide(['class' => null, 'reason' => "  Shared inbox,\n not a person "]);
        $this->assertSame('Shared inbox, not a person', $wire['reason']);
        $this->assertSame('Shared inbox, not a person', (new ColumnHandler())->columns('crm', 'contacts')['resource'][0]['reason']);
        $this->assertSame(['decision', 'Marked not personal: Shared inbox, not a person', 'crm.contacts.email',
            ['from' => 'email', 'to' => null, 'reason' => 'Shared inbox, not a person']], $this->activity()[0]);

        $this->assertSame('Shared inbox, not a person', $this->decide(['class' => null])['reason'], 'left out: stays');
        $this->assertCount(1, $this->activity());
        $this->assertNull($this->decide(['class' => null, 'reason' => ''])['reason']);
        $this->assertSame('Removed the reason for not personal', $this->activity()[1][1]);
        $this->decide(['class' => null, 'reason' => 'Again']);
        $this->assertSame('Gave a reason for not personal: Again', $this->activity()[2][1]);
        $this->assertNull($this->decide(['class' => 'email'])['reason'], 'a reason belongs to its decision');
        $this->assertNull($this->row()->decided_reason);
    }

    public function testAReasonBySomebodyElseIsTheirDecision(): void
    {
        $this->scan('masked', 'email', 100);
        $this->decide(['class' => null]);
        $this->db()->table(Tables::COLUMN)->update(['decided_at' => '2026-01-01 00:00:00']);
        $this->decide(['class' => null, 'reason' => 'One']);
        $this->assertStringStartsWith('2026-01-01', (string)$this->row()->decided_at);
        $this->actAs(2);
        $this->assertSame('User 2', $this->decide(['class' => null, 'reason' => 'Two'])['decided_by']);
        $this->assertStringStartsNotWith('2026-01-01', (string)$this->row()->decided_at);
    }

    public static function invalid(): array
    {
        return [
            'undecided with class' => [['undecided' => true, 'class' => null]],
            'undecided with reason' => [['undecided' => true, 'reason' => 'x']],
            'undecided false' => [['undecided' => false]],
            'undecided as text' => [['undecided' => 'true']],
            'reason with a class' => [['class' => 'email', 'reason' => 'x']],
            'reason not a text' => [['class' => null, 'reason' => ['x']]],
            'reason too long' => [['class' => null, 'reason' => str_repeat('ä', 201)]],
            'reason alone' => [['reason' => 'x']],
        ];
    }

    #[DataProvider('invalid')]
    public function testInvalidBodies(array $payload): void
    {
        $this->scan('masked', 'email', 100);
        try {
            $this->decide($payload);
            $this->fail('accepted');
        } catch (BadRequestException) {
            $this->assertSame('detected', $this->row()->source);
            $this->assertSame([], $this->activity());
        }
    }

    public function testTakingBackNeedsASystemAdministrator(): void
    {
        $this->scan('masked', 'email', 100);
        $this->decide(['class' => null]);
        $this->actAs(2, false);
        try {
            $this->decide(['undecided' => true]);
            $this->fail('accepted');
        } catch (ForbiddenException) {
            $this->assertSame('admin', $this->row()->source);
        }
    }

    public function testWorksBeforeTheMigrationRan(): void
    {
        $migration = require dirname(__DIR__, 3) . '/database/migrations/2026_12_25_000001_dm_decision_reason.php';
        $migration->down();
        ScanVerdict::forget();
        $this->scan('masked', 'email', 100);
        $this->assertNotContains('reason', (new OverviewHandler())->overview()['features']);
        $this->assertNull($this->decide(['class' => null])['reason']);
        try {
            $this->decide(['class' => null, 'reason' => 'x']);
            $this->fail('accepted');
        } catch (BadRequestException $e) {
            $this->assertStringContainsString('php artisan migrate', $e->getMessage());
        }
        $this->assertSame('masked', $this->decide(['undecided' => true])['verdict']);
    }

    public function testMigrationCanBeRepeated(): void
    {
        $this->scan('masked', 'email', 100);
        $migration = require dirname(__DIR__, 3) . '/database/migrations/2026_12_25_000001_dm_decision_reason.php';
        $both = [ScanVerdict::REASON, ScanVerdict::COLUMN];
        $migration->up();
        $this->assertTrue(Schema::hasColumns(Tables::COLUMN, $both));
        Schema::table(Tables::COLUMN, fn ($t) => $t->dropColumn(ScanVerdict::COLUMN));
        $migration->up();
        $this->assertTrue(Schema::hasColumns(Tables::COLUMN, $both), 'a run that stopped half way is completed');
        $migration->down();
        $migration->down();
        $this->assertFalse(Schema::hasColumn(Tables::COLUMN, ScanVerdict::REASON));
        $migration->up();
        $this->assertSame('masked', $this->row()->verdict, 'rows stay');
    }

    public function testTheSameDecisionForManyColumns(): void
    {
        foreach (['email', 'code', 'note'] as $column) {
            $this->db()->table(Tables::COLUMN)->insert(['service_id' => $this->service, 'table_name' => 'contacts', 'column_name' => $column,
                'verdict' => 'review', 'class' => 'email', 'tier' => 'identity', 'score' => 45, 'source' => 'detected']);
        }
        $many = fn (array $payload): array => (new ColumnHandler())->decideMany($payload);
        $version = PolicyVersion::current();
        $columns = $many(['ids' => ['crm.contacts.note', 'crm.contacts.code', 'crm.contacts.note'], 'class' => null, 'reason' => ' internal  codes '])['resource'];
        $this->assertSame(['crm.contacts.note', 'crm.contacts.code'], array_column($columns, 'id'));
        foreach ($columns as $c) {
            $this->assertSame(['clear', 'admin', 'User 1', 'internal codes'], [$c['verdict'], $c['source'], $c['decided_by'], $c['reason']]);
        }
        $this->assertGreaterThan($version, PolicyVersion::current());
        $rows = $this->db()->table(Tables::ACTIVITY)->where('kind', 'decision')->get();
        $this->assertCount(1, $rows);
        $this->assertSame('Marked 2 columns not personal: internal codes', $rows[0]->text);
        $this->assertSame(['crm.contacts.note', 'crm.contacts.code'], json_decode($rows[0]->meta, true)['columns']);
        $many(['ids' => ['crm.contacts.note', 'crm.contacts.code'], 'class' => null]);
        $this->assertSame(1, $this->db()->table(Tables::ACTIVITY)->count(), 'nothing changed');

        // One that does not exist: none is changed.
        try {
            $many(['ids' => ['crm.contacts.email', 'crm.contacts.gone'], 'class' => null]);
            $this->fail('expected 404');
        } catch (\DreamFactory\Core\Exceptions\NotFoundException $e) {
            $this->assertStringContainsString('crm.contacts.gone', $e->getMessage());
        }
        $this->assertSame('review', $this->db()->table(Tables::COLUMN)->where('column_name', 'email')->value('verdict'));

        // Taken back one by one, like any decision.
        $this->assertSame('review', $this->decide(['undecided' => true], 'note')['verdict']);
    }

    #[DataProvider('wrongLists')]
    public function testWrongLists(array $payload): void
    {
        $this->expectException(BadRequestException::class);
        (new ColumnHandler())->decideMany($payload);
    }

    public static function wrongLists(): array
    {
        return [
            'no list' => [['ids' => 'crm.contacts.email', 'class' => null]],
            'empty' => [['ids' => [], 'class' => null]],
            'not names' => [['ids' => [1], 'class' => null]],
            'too many' => [['ids' => array_map(fn ($i) => "crm.t.c$i", range(1, 501)), 'class' => null]],
            'no class' => [['ids' => ['crm.contacts.email']]],
            'with undecided' => [['ids' => ['crm.contacts.email'], 'undecided' => true]],
            'with id' => [['ids' => ['crm.contacts.email'], 'id' => 'crm.contacts.email', 'class' => null]],
        ];
    }

    public function testNothingRecognized(): void
    {
        $line = fn (string $text, int $points = 0) => json_encode(['lines' => [['text' => $text, 'points' => $points]]]);
        foreach ([null, '', '{}', $line('Column name "risk" matches no class'), $line('Key column (integer)'), $line('Only 3 non-null values sampled')] as $evidence) {
            $this->assertTrue(ScanVerdict::nothingRecognized($evidence), (string)$evidence);
        }
        $this->assertFalse(ScanVerdict::nothingRecognized($line('Column name "city" is known')));
        $this->assertFalse(ScanVerdict::nothingRecognized($line('Column name "x" matches no class', 15)));
    }

    public static function unchecked(): array
    {
        $line = static fn (string $text, int $points = 0) => ['lines' => [['text' => $text, 'points' => $points]]];

        return [
            'as the scan notes it' => [['unchecked' => 'no_values'] + $line('Column name "x" matches no class'), 'no_values'],
            'an earlier scan: no values' => [$line('Only 0 non-null values sampled'), 'no_values'],
            'an earlier scan: few values' => [$line('Only 4 non-null values sampled'), 'few_values'],
            'an earlier scan: names only' => [$line('Classified from the column name only; values were not sampled'), 'no_values'],
            'an earlier scan: a key' => [$line('Key column, never classified'), 'key_column'],
            'checked' => [$line('Column name "x" matches no class'), null],
            'found by its name' => [['total' => 45] + $line('Key column, only its name was looked at'), null],
            'nothing on record' => [[], null],
        ];
    }

    #[DataProvider('unchecked')]
    public function testWhyValuesWereNotChecked(array $evidence, ?string $why): void
    {
        $this->assertSame($why, ScanVerdict::unchecked(json_encode($evidence)));
    }

    public function testAColumnSaysWhetherItWasCheckedWhoeverDecided(): void
    {
        $this->scan('clear', null, 0, [['points' => 0, 'kind' => 'context', 'text' => 'Only 2 non-null values sampled']]);
        $wire = (new ColumnHandler())->columns('crm', null)['resource'][0];
        $this->assertSame([false, 'few_values', false], [$wire['checked'], $wire['unchecked_reason'], $wire['reason_needed']]);
        $wire = $this->decide(['class' => null]);
        $this->assertSame([false, 'few_values', 'admin'], [$wire['checked'], $wire['unchecked_reason'], $wire['source']]);

        $this->scan('masked', 'phone', 90, [], 'phone');
        $wire = $this->decide(['class' => 'phone'], 'phone');
        $this->assertSame([true, null], [$wire['checked'], $wire['unchecked_reason']]);
    }

    public function testWhichDecisionsNeedAReason(): void
    {
        $write = function (string $table, string $column, string $verdict, ?string $class): void {
            $this->scan($verdict, $class, $class === null ? 0 : 80, [], $column);
            $this->db()->table(Tables::COLUMN)->where('table_name', 'contacts')->update(['table_name' => $table]);
        };
        $write('plain', 'color', 'clear', null);
        $write('found', 'email', 'masked', 'email');
        $this->db()->table(Tables::COLUMN)->insert([
            ['service_id' => $this->service, 'table_name' => 'visits', 'column_name' => 'diagnosis', 'verdict' => 'masked', 'class' => 'special_category', 'source' => 'detected', 'score' => 90],
            ['service_id' => $this->service, 'table_name' => 'visits', 'column_name' => 'room', 'verdict' => 'clear', 'class' => null, 'source' => 'detected', 'score' => 0],
        ]);
        $ids = ['crm.plain.color', 'crm.found.email', 'crm.visits.room'];
        $needed = array_column((new ColumnHandler())->columns('crm', null)['resource'], 'reason_needed', 'id');
        $this->assertSame([false, true, true, true], [$needed[$ids[0]], $needed[$ids[1]], $needed[$ids[2]], $needed['crm.visits.diagnosis']]);
        $this->assertSame(0, ReasonNeeded::missing(), 'nobody decided yet');

        // Accepted without a reason, and still said to need one.
        $rows = (new ColumnHandler())->decideMany(['ids' => $ids, 'class' => null])['resource'];
        $this->assertSame([false, true, true], array_column($rows, 'reason_needed'));
        $this->assertSame(2, ReasonNeeded::missing());
        $handler = new ColumnHandler();
        $handler->decide('crm.found.email', ['class' => null, 'reason' => 'shared mailboxes']);
        $this->assertSame(1, ReasonNeeded::missing());
        $handler->decide('crm.visits.room', ['undecided' => true]);
        $this->assertSame(0, ReasonNeeded::missing());
    }
}
