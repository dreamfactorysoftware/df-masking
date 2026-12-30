<?php

namespace DreamFactory\Core\Masking\Tests\Unit\Baselines;

use DreamFactory\Core\Masking\Baselines\BaselineRegistry;
use DreamFactory\Core\Masking\Baselines\Checks;
use DreamFactory\Core\Masking\Baselines\Evaluator;
use DreamFactory\Core\Masking\Baselines\RequestLog;
use DreamFactory\Core\Masking\Baselines\State;
use DreamFactory\Core\Masking\Tests\TestCase;
use Illuminate\Support\Facades\Schema;
use PHPUnit\Framework\Attributes\DataProvider;

/** The check on logged reads with DreamFactory's request log (df-agents). */
final class RequestLogTest extends TestCase
{
    private const SINCE = 1_790_000_000;

    private function installLog(array $group = ['df.activity_ledger']): void
    {
        $this->bootHarness();
        Schema::create(RequestLog::TABLE, function ($t) {
            $t->bigIncrements('id');
            $t->string('service_name')->nullable();
            $t->timestamp('occurred_at')->nullable();
        });
        $this->app->instance('router', new class ($group) {
            public function __construct(private array $group)
            {
            }

            public function getMiddlewareGroups(): array
            {
                return ['df.api' => $this->group];
            }
        });
    }

    private function call(int $at): void
    {
        $this->db()->table(RequestLog::TABLE)->insert(['service_name' => 'crm', 'occurred_at' => gmdate('Y-m-d H:i:s', $at)]);
    }

    public function testNoLogOrNoRecorderIsNoLog(): void
    {
        $this->bootHarness();
        $this->assertNull(RequestLog::capture(['crm']));
        $this->installLog(['df.auth_check']);
        $this->call(self::SINCE);
        $this->assertNull(RequestLog::capture(['crm']), 'rows of a recorder that is no longer there');
    }

    public function testCapture(): void
    {
        $this->installLog();
        $empty = ['since' => null, 'last' => null, 'days' => 90, 'stopped' => false, 'inside' => 0];
        $this->assertSame($empty, RequestLog::capture(['crm']));
        $this->call(self::SINCE);
        $this->call(self::SINCE + 500);
        config(['df-agents.ledger.retention_days' => 0]);
        $this->assertSame(['since' => self::SINCE, 'last' => self::SINCE + 500, 'days' => 0] + $empty, RequestLog::capture(['crm']));
    }

    public function testACallAfterTheNewestEntry(): void
    {
        $this->installLog();
        $this->call(self::SINCE);
        Schema::create('access_usage', function ($t) {
            $t->string('last_service')->nullable();
            $t->timestamp('last_used_at')->nullable();
        });
        $use = fn (string $service, int $at) => $this->db()->table('access_usage')->insert(['last_service' => $service, 'last_used_at' => gmdate('Y-m-d H:i:s', $at)]);
        $use('system', self::SINCE + 9000);
        $use('crm', self::SINCE + 60);
        $this->assertFalse(RequestLog::capture(['crm'])['stopped']);
        $use('crm', self::SINCE + 9000);
        $this->assertTrue(RequestLog::capture(['CRM'])['stopped']);
    }

    public function testWhatRunsInsideTheServerIsCounted(): void
    {
        $this->installLog();
        foreach (['event_script', 'scheduler_tasks', 'api_builder_endpoint'] as $table) {
            Schema::create($table, fn ($t) => $t->boolean('is_active'));
            $this->db()->table($table)->insert([['is_active' => true], ['is_active' => false]]);
        }
        Schema::create('script_config', fn ($t) => $t->unsignedInteger('service_id'));
        $id = $this->db()->table('service')->insertGetId(['name' => 'report', 'type' => 'php', 'is_active' => true]);
        $this->db()->table('script_config')->insert(['service_id' => $id]);
        $this->assertSame(4, RequestLog::capture([])['inside']);
    }

    private static function check(string $baseline, ?array $log, array $platform = [], array $errors = []): array
    {
        $good = EvaluatorTest::good()->platform;
        $state = EvaluatorTest::good([
            'platform' => $platform + ['request_log' => $log, 'logged_reads' => ['crm' => false], 'logstash_events' => 0] + $good,
            'errors' => $errors,
        ]);

        return array_column(Evaluator::controls(BaselineRegistry::get($baseline), $state), null, 'id')[Checks::PLATFORM_AUDIT];
    }

    private static function log(array $override = []): array
    {
        return $override + ['since' => self::SINCE, 'last' => self::SINCE + 500, 'days' => 90, 'stopped' => false, 'inside' => 0];
    }

    public static function answers(): array
    {
        return [
            'enough' => ['hipaa', [], 'pass', 'request_log'],
            'kept forever' => ['pci_dss', ['days' => 0], 'pass', 'request_log'],
            'kept a year' => ['pci_dss', ['days' => 365], 'pass', 'request_log'],
            'shorter than the baseline asks' => ['pci_dss', [], 'fail', 'request_log_short'],
            'shorter than CJIS asks' => ['cjis', ['days' => 364], 'fail', 'request_log_short'],
            'empty' => ['hipaa', ['since' => null, 'last' => null], 'fail', 'request_log_empty'],
            'behind' => ['hipaa', ['stopped' => true], 'fail', 'request_log_stopped'],
            'empty and behind' => ['hipaa', ['since' => null, 'last' => null, 'stopped' => true], 'fail', 'request_log_stopped'],
            'reads inside the server' => ['hipaa', ['inside' => 2], 'fail', 'request_log_inside'],
        ];
    }

    /** The title is true beside "Every call to the APIs is written down". */
    public function testTheTitleSaysWhichReadsAreMissing(): void
    {
        $this->assertSame('Every call to the APIs is written down, what scripts read inside the server is not', Checks::openTitle(Checks::PLATFORM_AUDIT, 'request_log_inside'));
        $this->assertSame('Reads are not logged for every database', Checks::openTitle(Checks::PLATFORM_AUDIT, 'not_logged'));
    }

    #[DataProvider('answers')]
    public function testAnswers(string $baseline, array $log, string $status, string $code): void
    {
        $control = self::check($baseline, self::log($log));
        $this->assertSame([$status, $code], [$control['status'], $control['code']], (string)$control['detail']);
    }

    public function testTheSentenceSaysSinceWhenHowLongAndWhatIsLeftOut(): void
    {
        $pass = self::check('hipaa', self::log());
        $this->assertSame("DreamFactory's request log has the calls to your APIs since 2026-09-21 14:13 UTC and deletes each after 90 days. "
            . 'It leaves out the values callers searched for, the rows they got, and reads inside the server without a call.', $pass['detail']);
        $this->assertSame(['since' => '2026-09-21T14:13:20Z', 'days' => 90, 'setting' => 'DF_AGENTS_LEDGER_RETENTION_DAYS'], $pass['params']);
        $this->assertStringContainsString('and keeps them.', self::check('hipaa', self::log(['days' => 0]))['detail']);

        $short = self::check('pci_dss', self::log());
        $this->assertStringContainsString('Set DF_AGENTS_LEDGER_RETENTION_DAYS to 365 or more', $short['detail']);
        $this->assertSame(['kind' => 'none', 'route' => null], $short['fix']);
        $this->assertSame(365, $short['params']['min_days']);
    }

    public function testOtherLogsComeFirstAndNoLogIsAsBefore(): void
    {
        $this->assertSame('mongo_log', self::check('pci_dss', self::log(), ['mongo_logs' => true])['code']);
        $this->assertSame('logstash', self::check('pci_dss', self::log(), ['logged_reads' => ['crm' => true]])['code']);
        $this->assertSame('service_reports', self::check('hipaa', null)['code']);
        $this->assertSame('unknown', self::check('hipaa', null, [], ['platform.request_log' => 'x'])['code']);
    }

    public function testHowLongTheLogIsKeptIsACheckOfItsOwn(): void
    {
        $check = static function (?array $log, array $errors = [], bool $logstash = false): array {
            $state = EvaluatorTest::good(['platform' => ['request_log' => $log, 'logged_reads' => ['crm' => $logstash]] + EvaluatorTest::good()->platform, 'errors' => $errors]);

            return array_column(Evaluator::controls(BaselineRegistry::get('hipaa'), $state), null, 'id')[Checks::PLATFORM_REQUEST_LOG_RETENTION];
        };
        $short = $check(self::log());
        $this->assertSame(['fail', 'too_short', ['days' => 90, 'min_days' => 2190, 'setting' => 'DF_AGENTS_LEDGER_RETENTION_DAYS']], [$short['status'], $short['code'], $short['params']]);
        $this->assertStringContainsString('deletes a call after 90 days', $short['detail']);
        $this->assertSame(['pass', 'pass', 'na'], [$check(self::log(['days' => 0]))['status'], $check(self::log(['days' => 2190]))['status'], $check(null)['status']]);
        $this->assertSame('unknown', $check(null, ['platform.request_log' => 'x'])['code']);
        $this->assertSame('other_log', $check(self::log(), [], true)['code']);
    }

    public function testEveryAnswerHasACode(): void
    {
        foreach (BaselineRegistry::ids() as $id) {
            foreach ([EvaluatorTest::good(), EvaluatorTest::fresh(), new State(now: self::SINCE, errors: ['mode' => 'x', 'grants' => 'x'])] as $state) {
                foreach (Evaluator::controls(BaselineRegistry::get($id), $state) as $control) {
                    if (Checks::isManual($control['id'])) {
                        $this->assertNull($control['code']);
                        continue;
                    }
                    $this->assertMatchesRegularExpression('/^[a-z]+(_[a-z]+)*$/', (string)$control['code']);
                    $this->assertNotSame('open', $control['code'], "$id {$control['id']}: every fail names what is open");
                }
            }
        }
    }
}
