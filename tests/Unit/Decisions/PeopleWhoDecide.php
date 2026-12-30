<?php

namespace DreamFactory\Core\Masking\Tests\Unit\Decisions;

use DreamFactory\Core\Exceptions\RestException;
use DreamFactory\Core\Masking\Decisions\Columns;
use DreamFactory\Core\Masking\Decisions\Deciders;
use DreamFactory\Core\Masking\Decisions\Mail;
use DreamFactory\Core\Masking\Decisions\Questions;
use DreamFactory\Core\Masking\Support\CallerColumns;
use DreamFactory\Core\Masking\Support\PolicyVersion;
use DreamFactory\Core\Masking\Support\Subject;
use DreamFactory\Core\Masking\Support\Tables;
use DreamFactory\Core\Masking\Tests\Unit\Platform\ActsAsCaller;
use DreamFactory\Core\Masking\Tests\Unit\Platform\CallersOfAnInstance;
use DreamFactory\Core\System\Components\ChangeLog;
use DreamFactory\Core\System\Components\ServerPlace;
use Illuminate\Database\DatabaseTransactionsManager;
use Illuminate\Http\Request;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Schema;

/** The API claims with somebody who decides about it, a deputy, and somebody who does not. Now is 2026-12-28 10:00 UTC. */
trait PeopleWhoDecide
{
    use ActsAsCaller;
    use CallersOfAnInstance {
        CallersOfAnInstance::setUp as private setUpInstance;
    }

    /** @var list<array{0:string,1:string,2:string}> to, subject, text */
    private array $mails = [];

    protected function setUp(): void
    {
        $this->setUpInstance();
        Carbon::setTestNow('2026-12-28 10:00:00');
        $manager = new DatabaseTransactionsManager();
        $this->app->instance('db.transactions', $manager);
        $this->db()->setTransactionManager($manager);
        $this->app->instance('request', Request::create('/api/v2/system/data_decision', 'POST'));
        $file = (new \ReflectionClass(ServerPlace::class))->getFileName();
        (require dirname($file, 3) . '/database/migrations/2026_12_29_000001_create_system_contact_tables.php')->up();
        Schema::create('system_custom', function ($t) {
            $t->string('name');
            $t->text('value')->nullable();
        });
        $db = $this->db();
        $db->table('system_custom')->insert(['name' => 'ui_server_address', 'value' => '{"origin":"https://api.example.test","name":"Production","timezone":"Europe/Berlin"}']);
        $at = ['created_at' => '2026-12-01 00:00:00', 'updated_at' => '2026-12-01 00:00:00'];
        $db->table('system_contact')->insert([
            $at + ['id' => 5, 'name' => 'Carl Ode', 'email' => 'carl@example.test', 'deputy_id' => null],
            $at + ['id' => 3, 'name' => 'Anna Berg', 'email' => 'anna@example.test', 'deputy_id' => 5],
            $at + ['id' => 6, 'name' => 'Eva Lund', 'email' => null, 'deputy_id' => null],
        ]);
        $db->table(Tables::COLUMN)->insert([
            ['service_id' => 1, 'table_name' => 'members', 'column_name' => 'born', 'verdict' => 'masked', 'class' => 'date_of_birth', 'tier' => 'quasi', 'score' => 90, 'source' => 'detected', 'db_type' => 'date', 'ordinal' => 3, 'examples' => null],
            ['service_id' => 1, 'table_name' => 'claims', 'column_name' => 'email', 'verdict' => 'masked', 'class' => 'email', 'tier' => 'identity', 'score' => 90, 'source' => 'detected', 'db_type' => 'varchar(90)', 'ordinal' => 3, 'examples' => '[{"format":"initial","value":"q***@from-a-row.test"},{"format":"redact","value":"from-a-row"}]'],
            ['service_id' => 1, 'table_name' => 'claims', 'column_name' => 'misc', 'verdict' => 'review', 'class' => 'phone', 'tier' => 'identity', 'score' => 50, 'source' => 'detected', 'db_type' => 'varchar(40)', 'ordinal' => 4, 'examples' => null],
        ]);
        Mail::$state = 'ready';
        Mail::$sender = function (array $to, string $subject, string $text): array {
            $this->mails[] = [$to[0], $subject, $text];

            return [];
        };
        ChangeLog::reset();
        // the change log asks the application who is calling, which this container is not (tested in df-system)
        (new \ReflectionProperty(ChangeLog::class, 'who'))->setValue(null, ['id' => 1, 'name' => 'User 1', 'via' => null, 'origin' => 'interface']);
        $this->fresh();
        Deciders::name(['service' => 'claims', 'contact_ids' => [3]]);
    }

    protected function tearDown(): void
    {
        Mail::$sender = Mail::$state = null;
        Carbon::setTestNow();
        ChangeLog::reset();
        parent::tearDown();
    }

    /** As a new request begins. */
    private function fresh(): void
    {
        PolicyVersion::bump();
        $this->forgetMemos();
        CallerColumns::forget();
    }

    /** What a caller gets now: a word, by the settings that are stored. */
    private function gets(string $who, string $table, string $column): string
    {
        $this->fresh();

        return (new Columns())->now(Subject::fromKey($who), CallerColumns::place(1, $table, $column));
    }

    /** Everything about data as it is stored. */
    private function settings(): array
    {
        return array_map(fn (string $table): array => json_decode(json_encode($this->db()->table($table)->orderBy('id')->get()), true), [Tables::CALLER_COLUMN, Tables::ROLE_ACCESS, Tables::COLUMN]);
    }

    /** Masks everything the dashboard gets, so that an answer has something to give. */
    private function cover(array $columns = [['claims', 'email'], ['members', 'email'], ['members', 'born']], string $who = 'role:1'): void
    {
        (new \DreamFactory\Core\Masking\Resources\Handlers\CallersHandler())->patch(['changes' => [['who' => $who, 'columns' => array_map(
            static fn (array $c): array => ['service' => 'claims', 'table' => $c[0], 'column' => $c[1], 'values' => 'masked'],
            $columns
        )]]]);
        $this->fresh();
    }

    private static function email(array $more = []): array
    {
        return $more + ['who' => 'role:1', 'kind' => 'email', 'columns' => ['claims.email'], 'ask' => 'real'];
    }

    private function ask(array $items, array $more = []): array
    {
        return Questions::ask($more + ['service' => 'claims', 'contact_id' => 3, 'items' => $items, 'what_for' => 'Reminder letters']);
    }

    /** @return array{0:int,1:string,2:array} status, code and context of what is refused */
    private function refused(\Closure $do): array
    {
        try {
            $do();
        } catch (RestException $e) {
            return [$e->getStatusCode(), (string)($e->getContext()['code'] ?? ''), (array)$e->getContext()];
        }
        $this->fail('It was not refused.');
    }

    private function notSuper(): void
    {
        $this->db()->table('user')->insertOrIgnore(['id' => 9, 'name' => 'Other Admin', 'email' => 'other@example.test', 'is_sys_admin' => true]);
        $this->designateRootAdmin(1);
        $this->actAs(9);
    }

    private function nobody(): void
    {
        $this->actAs(null, false);
    }
}
