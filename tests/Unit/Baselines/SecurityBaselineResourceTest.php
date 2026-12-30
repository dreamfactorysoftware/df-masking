<?php

namespace DreamFactory\Core\Masking\Tests\Unit\Baselines;

use DreamFactory\Core\Components\InternalServiceRequest;
use DreamFactory\Core\Utility\ResponseFactory;
use DreamFactory\Core\Masking\Baselines\BaselineService;
use DreamFactory\Core\Masking\Baselines\Readers;
use DreamFactory\Core\Masking\Resources\SecurityBaseline;
use DreamFactory\Core\Masking\Support\Activity;
use DreamFactory\Core\Masking\Support\Caller;
use DreamFactory\Core\Masking\Support\Catalog;
use DreamFactory\Core\Masking\Support\Coverage;
use DreamFactory\Core\Masking\Support\PolicyVersion;
use DreamFactory\Core\Masking\Support\Settings;
use DreamFactory\Core\Masking\Support\Tables;
use DreamFactory\Core\Masking\Tests\TestCase;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Session\ArraySessionHandler;
use Illuminate\Session\Store;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Facade;
use Illuminate\Support\Facades\Schema;
use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpFoundation\StreamedResponse;

/**
 * system/security_baseline through DreamFactory's RestHandler: who may call it (sys
 * admins only, for reads too), the 409 for mode On before the first scan, and the CSV
 * export (columns, and text/csv whatever the Accept header says).
 */
final class SecurityBaselineResourceTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        $this->bootHarness();
        Schema::table('service', function (Blueprint $t) {
            $t->timestamp('created_date')->nullable();
        });
        Schema::create('service_event_map', function (Blueprint $t) {
            $t->increments('id');
            $t->unsignedInteger('service_id');
            $t->string('event');
        });
        Schema::create('cors_config', function (Blueprint $t) {
            $t->increments('id');
            $t->string('origin');
            $t->boolean('enabled')->default(true);
        });
        DB::table('user')->insert([
            ['id' => 1, 'name' => 'Alex Admin', 'email' => 'k@example.test', 'is_sys_admin' => true],
            ['id' => 5, 'name' => 'App User', 'email' => 'u@example.test', 'is_sys_admin' => false],
        ]);
        BaselineService::$scanStarter = function (): void {
        };
    }

    protected function tearDown(): void
    {
        BaselineService::$scanStarter = null;
        parent::tearDown();
    }

    /** A DreamFactory session with the keys df-core's Session helper reads. */
    private function actAs(?int $userId, bool $sysAdmin, ?int $roleId = null): void
    {
        if (!class_exists('Session', false)) {
            class_alias(\Illuminate\Support\Facades\Session::class, 'Session');
        }
        $store = new Store('df-test', new ArraySessionHandler(60));
        if ($userId !== null) {
            $store->put('user', ['id' => $userId, 'is_sys_admin' => $sysAdmin, 'name' => 'User ' . $userId]);
        }
        $store->put('has_role', $roleId !== null);
        if ($roleId !== null) {
            $store->put('role', ['id' => $roleId]);
        }
        $this->app->instance('session', $store);
        Facade::clearResolvedInstance('session');
        Caller::forget();
    }

    private function call(string $verb, string $path, array $payload = [], array $params = []): array
    {
        $request = new InternalServiceRequest();
        $request->setMethod($verb);
        $request->setParameters($params);
        $request->setPayloadData($payload);
        $response = (new SecurityBaseline(['name' => 'security_baseline']))->handleRequest($request, $path);

        return [$response->getStatusCode(), $response instanceof StreamedResponse ? self::streamed($response) : $response->getContent()];
    }

    private static function streamed(StreamedResponse $response): string
    {
        ob_start();
        try {
            $response->sendContent();
        } finally {
            $body = (string)ob_get_clean();
        }

        return $body;
    }

    /**
     * A GET as DreamFactory's RestController answers it over HTTP: Redirect and Streamed
     * responses go out as they are; anything else goes through ResponseFactory::sendResponse(),
     * which renegotiates the body against the Accept header (null = no Accept header, so
     * DreamFactory's default response type applies).
     *
     * @return array{0:int,1:?string,2:?string,3:string} status, Content-Type, Content-Disposition, body
     */
    private function deliver(string $path, array $params, ?string $accept): array
    {
        if (!class_exists('Request', false)) {
            class_alias(\Illuminate\Support\Facades\Request::class, 'Request');
        }
        $server = $accept === null ? [] : ['HTTP_ACCEPT' => $accept];
        $this->app->instance('request', \Illuminate\Http\Request::create('/api/v2/system/security_baseline/' . $path, 'GET', $params, [], [], $server));
        Facade::clearResolvedInstance('request');
        $this->app['config']->set('df.default_response_type', 'application/json');

        $request = new InternalServiceRequest();
        $request->setMethod('GET');
        $request->setParameters($params);
        if ($accept !== null) {
            $request->setHeaders(['accept' => $accept]);
        }
        $response = (new SecurityBaseline(['name' => 'security_baseline']))->handleRequest($request, $path);
        if (!($response instanceof StreamedResponse || $response instanceof RedirectResponse)) {
            $response = ResponseFactory::sendResponse($response, $request);
        }
        $body = $response instanceof StreamedResponse ? self::streamed($response) : (string)$response->getContent();

        return [
            $response->getStatusCode(),
            $response->headers->get('Content-Type'),
            $response->headers->get('Content-Disposition'),
            $body,
        ];
    }

    private static function message(mixed $body): string
    {
        return is_array($body) ? (string)($body['error']['message'] ?? json_encode($body)) : (string)$body;
    }

    /** A role given system access is still not a sys admin (reads included). */
    public function testOnlySysAdminsCanReadOrWrite(): void
    {
        $this->actAs(5, false, 3);
        [$status, $body] = $this->call('GET', '');
        $this->assertSame(403, $status);
        $this->assertStringContainsString('Only a system administrator can view Compliance baselines', self::message($body));
        $this->assertSame(403, $this->call('GET', 'hipaa/report', [], ['format' => 'csv'])[0]);

        [$status, $body] = $this->call('POST', 'hipaa/apply');
        $this->assertSame(403, $status);
        $this->assertStringContainsString('Only a system administrator can change Compliance baselines', self::message($body));
        $this->assertSame(403, $this->call('DELETE', 'hipaa')[0]);
        $this->assertSame(0, DB::table(Tables::BASELINE)->count(), 'nothing adopted');

        $this->actAs(null, false);
        $this->assertSame(403, $this->call('GET', 'hipaa')[0], 'no session at all');

        $this->actAs(1, true);
        [$status, $body] = $this->call('GET', '');
        $this->assertSame(200, $status);
        $this->assertCount(7, $body['resource']);
    }

    /** Apply with mode on before the first completed scan is a 409. */
    public function testModeOnBeforeTheFirstScanIs409(): void
    {
        $this->actAs(1, true);
        [$status, $body] = $this->call('POST', 'gdpr/apply', ['mode' => 'on']);
        $this->assertSame(409, $status);
        $this->assertSame('Scan your databases before turning masking on.', self::message($body));
        $this->assertSame(0, DB::table(Tables::BASELINE)->count());

        // A finished scan that found columns (the cached first-scan marker alone is not enough).
        DB::table(Tables::SCAN)->insert(['status' => 'done', 'progress' => 100, 'columns_total' => 3, 'columns_done' => 3,
            'started_at' => now(), 'finished_at' => now(), 'created_at' => now(), 'updated_at' => now()]);
        [$status, $body] = $this->call('POST', 'gdpr/apply', ['mode' => 'on']);
        $this->assertSame(200, $status, self::message($body));
        $this->assertFalse($body['scan_started']);
        Settings::flush();
        $this->assertSame('on', Settings::mode());
    }

    /** The CSV export carries the frameworks and the disclaimer. */
    public function testCsvExportCarriesFrameworksAndDisclaimer(): void
    {
        $this->actAs(1, true);
        [$status, $body] = $this->call('GET', 'cjis/report', [], ['format' => 'csv']);
        $this->assertSame(200, $status);
        $rows = array_map(fn ($l) => str_getcsv($l, ',', '"', ''), array_values(array_filter(explode("\n", trim((string)$body)))));
        $this->assertSame(['frameworks', 'disclaimer'], array_slice($rows[0], -2));
        $this->assertSame('FBI CJIS Security Policy v6.1', $rows[1][8]);
        $this->assertStringContainsString('not a certification', $rows[1][9]);
    }

    /**
     * With format=csv the export is CSV whatever the Accept header says (before: Accept:
     * application/json, or no Accept header at all, turned it into JSON rows).
     */
    public function testCsvIgnoresTheAcceptHeader(): void
    {
        $this->actAs(1, true);
        foreach (['application/json', null, '*/*', 'text/csv', 'application/xml'] as $accept) {
            $label = 'Accept: ' . ($accept ?? '(none)');
            [$status, $type, $disposition, $body] = $this->deliver('hipaa/report', ['format' => 'csv'], $accept);
            $this->assertSame(200, $status, $label);
            $this->assertMatchesRegularExpression('#^text/csv(;|$)#', (string)$type, $label);
            $this->assertMatchesRegularExpression('#^attachment; filename="dreamfactory-hipaa-baseline-\d{4}-\d{2}-\d{2}\.csv"$#', (string)$disposition, $label);
            $this->assertStringStartsWith('baseline_id,baseline,control_id,title,status,detail,references,generated_at,frameworks,disclaimer', $body, $label);
            $this->assertNull(json_decode($body, true), $label . ': not JSON');
        }

        // JSON stays DreamFactory's ordinary response.
        [$status, $type, , $body] = $this->deliver('hipaa/report', [], 'application/json');
        $this->assertSame(200, $status);
        $this->assertSame('application/json', $type);
        $this->assertSame('hipaa', json_decode($body, true)['baseline']['id'] ?? null);
        // Errors stay JSON errors.
        [$status, , , $body] = $this->deliver('hipaa/report', ['format' => 'xml'], null);
        $this->assertSame(400, $status);
        $this->assertStringContainsString("format must be 'json' or 'csv'", $body);
    }

    /** DreamFactory's service manager, as far as Support\Coverage asks it: every service is a covered database. */
    private function coverServices(): void
    {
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
    }

    private function column(int $service, string $table, string $column, string $verdict, ?string $class = null, string $source = 'detected'): void
    {
        DB::table(Tables::COLUMN)->insert(['service_id' => $service, 'table_name' => $table, 'column_name' => $column, 'verdict' => $verdict,
            'class' => $class, 'tier' => $class ? Catalog::tierOf($class) : null, 'score' => 0, 'source' => $source]);
    }

    public function testWhatTheRulesOfABaselineWouldMatch(): void
    {
        $this->coverServices();
        DB::table('service')->insert(['id' => 10, 'name' => 'crm', 'type' => 'mysql']);
        $this->column(10, 'cards', 'card_no', 'clear');
        $this->column(10, 'cards', 'pan', 'clear', null, 'admin');
        $this->column(10, 'cards', 'cc_num', 'masked', 'card_number');
        $this->column(10, 'cards', 'color', 'clear');
        $this->actAs(1, true);

        DB::enableQueryLog();
        [$status, $body] = $this->call('GET', 'pci_dss/rules');
        $reads = array_filter(array_column(DB::getQueryLog(), 'query'), fn (string $sql) => str_contains($sql, 'from "' . Tables::COLUMN . '"') && str_contains($sql, '"evidence"'));
        $this->assertCount(1, $reads, 'the columns are read once for all rules');
        $this->assertSame(200, $status);
        $rule = $body['rules'][0];
        $this->assertSame(['card_number', false, 3, 1], [$rule['class'], $rule['exists'], $rule['matches'], $rule['new']]);
        $this->assertSame([
            ['id' => 'crm.cards.card_no', 'verdict' => 'clear', 'class' => null, 'new' => true],
            ['id' => 'crm.cards.pan', 'verdict' => 'clear', 'class' => null, 'new' => false],
            ['id' => 'crm.cards.cc_num', 'verdict' => 'masked', 'class' => 'card_number', 'new' => false],
        ], $rule['columns']);
        $this->assertSame(0, DB::table(Tables::RULE)->count(), 'nothing is added');
        $this->assertSame([], $this->call('GET', 'gdpr/rules')[1]['rules']);
        $this->actAs(5, false, 1);
        $this->assertSame(403, $this->call('GET', 'pci_dss/rules')[0]);
    }

    public function testTheReportListsReadersByTheWayTheyComeIn(): void
    {
        $this->coverServices();
        DB::table('service')->insert([['id' => 10, 'name' => 'crm', 'type' => 'mysql'], ['id' => 11, 'name' => 'shop', 'type' => 'mysql']]);
        $this->column(10, 'people', 'email', 'masked', 'email');
        $this->column(10, 'people', 'ssn', 'review', 'national_id');
        $this->column(10, 'secrets', 'token', 'masked', 'credential');
        $this->column(11, 'items', 'color', 'clear');
        DB::table('user')->insert([
            ['id' => 6, 'name' => 'Role User', 'email' => 'r@example.test', 'is_sys_admin' => false],
            ['id' => 7, 'name' => 'Gone', 'email' => 'g@example.test', 'is_sys_admin' => false],
        ]);
        DB::table('user')->where('id', 7)->update(['is_active' => false]);
        DB::table('role')->insert([['id' => 1, 'name' => 'all'], ['id' => 2, 'name' => 'people only'], ['id' => 3, 'name' => 'shop only'], ['id' => 4, 'name' => 'no list']]);
        $row = fn (int $role, ?int $service, string $component, int $verbs = 31, int $requestor = 3) => ['role_id' => $role, 'service_id' => $service, 'component' => $component, 'verb_mask' => $verbs, 'requestor_mask' => $requestor];
        DB::table('role_service_access')->insert([
            $row(1, null, '*'), $row(2, 10, '_table/people/*', 1), $row(3, 11, '*'),
            $row(4, 10, '*'), $row(4, 10, '_table/people', 0), $row(4, 10, '_table/secrets', 31, 2), $row(4, 10, '_table/secrets/*', 2),
        ]);
        DB::table('app')->insert([
            ['id' => 1, 'name' => 'website', 'api_key' => 'k-1', 'role_id' => 1, 'is_active' => true],
            ['id' => 2, 'name' => 'agent:9', 'api_key' => 'k-2', 'role_id' => 2, 'is_active' => true],
            ['id' => 3, 'name' => 'shop', 'api_key' => 'k-3', 'role_id' => 3, 'is_active' => true],
            ['id' => 4, 'name' => 'stopped', 'api_key' => 'k-4', 'role_id' => 1, 'is_active' => false],
            ['id' => 5, 'name' => 'partial', 'api_key' => 'k-5', 'role_id' => 4, 'is_active' => true],
        ]);
        DB::table('user_to_app_to_role')->insert(['user_id' => 6, 'app_id' => 1, 'role_id' => 2]);
        DB::table(Tables::ROLE_ACCESS)->insert(['role_id' => 2, 'enabled' => false, 'scope' => 'except_restricted', 'enforce' => true]);
        PolicyVersion::bump();
        $this->actAs(1, true);

        $access = $this->call('GET', 'hipaa/report')[1]['access'];
        $short = array_map(fn ($r) => [$r['way'], $r['name'], $r['role'], $r['values'], $r['tables']], $access['readers']);
        $this->assertSame([
            ['agent', 'agent:9', 'people only', 'masked', 1],
            ['key', 'partial', 'no list', 'real', 2], // people by id, secrets by "*"
            ['key', 'website', 'all', 'real', 2],
            ['signed_in', 'Role User', 'people only', 'masked', 1],
            ['admin', 'Alex Admin', null, 'real', 2],
        ], $short);
        $this->assertSame(['crm'], $access['readers'][2]['databases']);
        foreach ($access['readers'] as $reader) {
            $this->assertCount($reader['tables'], $reader['reads'], 'every table is named');
            $columns = array_map(static fn (array $t): int => count($t['real']) + count($t['masked']), $reader['reads']);
            $this->assertSame(array_sum(array_column($reader['classes'], 'columns')), array_sum($columns), 'the same columns');
        }
        $this->assertContains('Role User', $access['readers'][3]['people']);
        $this->assertSame(['national_id', 'credential', 'email'], array_column($access['readers'][2]['classes'], 'class'), 'national ids first');
        $this->assertSame([false, false], [$access['admins_masked_in_every_mode'], $access['ai_as_admin_masked_in_every_mode']]);
        $this->assertSame(['masked' => 1, 'total' => 3], $access['keys']);
        $this->assertSame([['App User'], 1], [$access['users_without_role'], $access['users_without_role_total']]);
        $this->assertSame(['people only'], $access['roles_masked_in_every_mode']);
        $this->assertStringNotContainsString('k-1', json_encode($access));

        Settings::set(Settings::MODE, 'on');
        DB::table(Tables::ROLE_ACCESS)->insert(['role_id' => 1, 'enabled' => true, 'scope' => 'except_restricted']);
        PolicyVersion::bump();
        $access = $this->call('GET', 'hipaa/report')[1]['access'];
        $this->assertSame(['masked', 'masked', 'partly', 'masked', 'masked'], array_column($access['readers'], 'values'));

        // Both stored by hand: masked, so the report does not list it among those with real values.
        DB::table(Tables::ROLE_ACCESS)->where('role_id', 2)->update(['enabled' => true]);
        DB::table('user')->insert(['id' => 8, 'name' => 'Zoe', 'email' => 'z@example.test', 'is_sys_admin' => false]);
        $access = $this->call('GET', 'hipaa/report')[1]['access'];
        $this->assertSame(['all'], array_column($access['roles_with_real_values'], 'role'));
        $this->assertSame(['users_without_role' => ['App User'], 'users_without_role_total' => 2], Readers::peopleWithoutRole(1));
    }

    public function testTheReportNamesThePartsThatCouldNotBeRead(): void
    {
        $this->coverServices();
        DB::table('service')->insert(['id' => 10, 'name' => 'crm', 'type' => 'mysql']);
        $this->column(10, 'people', 'email', 'masked', 'email');
        $this->actAs(1, true);
        $this->assertSame([], $this->call('GET', 'hipaa/report')[1]['incomplete']);

        Schema::drop('role_service_access');
        $report = $this->call('GET', 'hipaa/report')[1];
        $this->assertNull($report['access']['readers']);
        $this->assertContains('readers', $report['incomplete']);
        Schema::drop(Tables::ACTIVITY);
        $this->assertContains('activity', $this->call('GET', 'hipaa/report')[1]['incomplete']);
    }

    public function testOnlyAdminsSeeTheReadersOfAFinding(): void
    {
        $this->actAs(5, false, 1);
        $this->assertSame(403, $this->call('GET', 'hipaa/readers', [], ['control' => 'masking.mode'])[0]);
        $this->actAs(1, true);
        $this->assertSame(400, $this->call('GET', 'hipaa/readers')[0]);
        $this->assertSame([200, []], [($answer = $this->call('GET', 'hipaa/readers', [], ['control' => 'masking.mode']))[0], $answer[1]['readers']]);
    }

    public function testTheReportOfOneDatabaseAndSingleColumns(): void
    {
        $this->coverServices();
        DB::table('service')->insert([['id' => 10, 'name' => 'crm', 'label' => 'CRM', 'type' => 'mysql'], ['id' => 11, 'name' => 'shop', 'label' => 'Web shop', 'type' => 'mysql']]);
        $this->column(10, 'people', 'ssn', 'masked', 'national_id');
        $this->column(10, 'people', 'email', 'masked', 'email');
        $this->column(11, 'orders', 'email', 'masked', 'email');
        $this->column(11, 'orders', 'phone', 'clear', null, 'admin');
        DB::table('role')->insert([['id' => 1, 'name' => 'both']]);
        DB::table('role_service_access')->insert(['role_id' => 1, 'service_id' => null, 'component' => '*', 'verb_mask' => 31, 'requestor_mask' => 3]);
        DB::table('app')->insert(['id' => 1, 'name' => 'website', 'api_key' => 'k-1', 'role_id' => 1, 'is_active' => true]);
        DB::table(Tables::CALLER_COLUMN)->insert(['who' => 'role:1', 'service_id' => 10, 'table_name' => 'people', 'column_name' => 'email', 'place' => hash('sha256', "10\0people\0email"), 'gets' => 'real']);
        Settings::set(Settings::MODE, 'on');
        Activity::log('decision', 'Set class', 'shop.orders.email');
        Activity::log('decision', 'Set class', 'shopping.orders.email');
        $this->actAs(1, true);

        $report = $this->call('GET', 'hipaa/report')[1];
        $this->assertNull($report['scope']);
        $this->assertSame(['crm', 'shop'], array_column($report['services'], 'service'), 'the most columns first');
        $this->assertSame('crm', $report['suggested_service']);
        $website = $report['access']['readers'][0];
        $this->assertSame(['partly', [['column' => 'crm.people.email', 'values' => 'real']]], [$website['values'], $website['exceptions']]);
        $this->assertSame([['name' => 'both', 'columns' => 1, 'restricted' => 0]], $report['access']['callers_with_real_columns']);
        $groups = (new \DreamFactory\Core\Masking\Resources\Handlers\OverviewHandler())->overview();
        $this->assertSame(['personal' => 3, 'decide' => 0, 'not_personal' => 1, 'nothing_found' => 0], $report['masking']['inventory']['groups']);
        $this->assertSame($groups['groups'], $report['masking']['inventory']['groups'], 'the numbers of the list of columns');
        $this->assertSame([], $website['waiting']);
        $this->column(10, 'people', 'phone', 'review', 'phone');
        $this->column(10, 'visits', 'email', 'clear', null);
        PolicyVersion::bump();
        $report = $this->call('GET', 'hipaa/report')[1];
        $this->assertSame(['crm.visits.email'], $report['access']['readers'][0]['waiting']);
        $this->assertSame([2, 2], [$report['masking']['inventory']['groups']['decide'], $report['masking']['inventory']['services'][0]['groups']['decide']]);

        $report = $this->call('GET', 'hipaa/report', [], ['service' => 'shop'])[1];
        $this->assertSame(['service' => 'shop', 'label' => 'Web shop'], $report['scope']);
        $this->assertSame(['shop'], array_column($report['masking']['inventory']['services'], 'service'));
        $this->assertSame(2, $report['masking']['inventory']['totals']['columns']);
        $this->assertSame(['shop.orders.phone'], array_column($report['masking']['marked_not_sensitive']['entries'], 'column'));
        $this->assertSame([['shop'], 'masked', []], [$report['access']['readers'][0]['databases'], $report['access']['readers'][0]['values'], $report['access']['readers'][0]['exceptions']]);
        $this->assertSame(['shop.orders.email'], array_column($report['activity']['entries'], 'target'));
        $this->assertSame(404, $this->call('GET', 'hipaa/report', [], ['service' => 'none'])[0]);
        $this->assertSame('crm', $this->call('GET', 'hipaa')[1]['suggested_service']);
    }

    public function testARuleThatMatchesNothingSaysWhy(): void
    {
        $this->coverServices();
        DB::table('service')->insert(['id' => 10, 'name' => 'crm', 'label' => 'CRM', 'type' => 'mysql']);
        $this->actAs(1, true);
        $why = fn (): array => array_column($this->call('GET', 'hipaa/rules')[1]['rules'], 'why');
        $never = ['code' => 'not_scanned', 'columns' => [], 'databases' => ['CRM']];
        $this->assertSame([$never, $never], $why());

        $key = ['evidence' => json_encode(['total' => 0, 'lines' => [['points' => 0, 'text' => 'Key column, only its name was looked at']]])];
        $this->column(10, 'claims', 'id', 'clear');
        $this->column(10, 'claims', 'color', 'clear');
        DB::table(Tables::COLUMN)->update(['scanned_at' => now()]);
        $none = ['code' => 'no_such_name', 'columns' => [], 'databases' => []];
        $this->assertSame([$none, $none], $why());

        // The number of a patient and of a plan member, as keys.
        $this->column(10, 'claims', 'patient_id', 'clear');
        $this->column(10, 'claims', 'member_id', 'review', 'special_category');
        $this->assertSame([$none, $none], $why(), 'no keys as far as the scan says');
        DB::table(Tables::COLUMN)->whereIn('column_name', ['id', 'patient_id', 'member_id'])->update($key);
        $this->assertSame([
            ['code' => 'key_column', 'columns' => ['crm.claims.patient_id'], 'databases' => []],
            ['code' => 'key_column', 'columns' => ['crm.claims.member_id'], 'databases' => []],
        ], $why());

        $this->column(10, 'claims', 'mrn', 'clear');
        $this->assertNull($why()[0], 'it matches something');
    }

    public function testTheChosenBaselineIsOneSettingForAllAdmins(): void
    {
        DB::table('user')->insert(['id' => 2, 'name' => 'Priya Shah', 'email' => 'p@example.test', 'is_sys_admin' => true]);
        $chosen = fn (): array => array_keys(array_filter(array_column($this->call('GET', '')[1]['resource'], 'chosen', 'id')));
        $this->actAs(1, true);
        $this->assertSame([], $chosen());

        [$status, $body] = $this->call('PATCH', 'glba', ['chosen' => true]);
        $this->assertSame([200, true, 'User 1', false], [$status, $body['chosen'], $body['chosen_by'], $body['adopted']]);
        $this->assertMatchesRegularExpression('/^\d{4}-\d\d-\d\dT/', (string)$body['chosen_at']);
        $this->assertSame(['off', 0], [Settings::mode(), DB::table(Tables::RULE)->count()], 'nothing else changes');
        $this->actAs(2, true);
        $this->assertSame(['glba'], $chosen());
        $this->call('PATCH', 'glba', ['chosen' => true]);
        $this->assertSame(['Chose the GLBA baseline'], DB::table(Tables::ACTIVITY)->where('kind', 'baseline')->pluck('text')->map(fn ($t) => preg_replace('/GLBA.*(?= baseline)/', 'GLBA', $t))->all());

        // Applying another one does not change the choice; none can be chosen, and Apply chooses then.
        $this->call('POST', 'hipaa/apply');
        $this->assertSame(['glba'], $chosen());
        $body = $this->call('PATCH', 'glba', ['chosen' => false])[1];
        $this->assertSame([false, null, null], [$body['chosen'], $body['chosen_by'], $body['chosen_at']]);
        $this->assertSame([], $chosen(), 'none, although one is applied');
        $this->call('POST', 'hipaa/apply');
        $this->assertSame(['hipaa'], $chosen());

        // No longer tracked, no longer chosen.
        $this->call('PATCH', 'hipaa', ['chosen' => true]);
        $this->call('DELETE', 'hipaa');
        $this->assertSame([], $chosen());
    }

    public function testWhoMayChooseABaselineAndWhatToSend(): void
    {
        $this->actAs(1, true);
        foreach ([[], ['chosen' => 'yes'], ['chosen' => null]] as $payload) {
            $this->assertSame(400, $this->call('PATCH', 'glba', $payload)[0]);
        }
        $this->assertSame(404, $this->call('PATCH', 'nothing', ['chosen' => true])[0]);
        $this->assertSame(400, $this->call('PATCH', 'glba/apply', ['chosen' => true])[0]);
        $this->actAs(5, false, 1);
        $this->assertSame(403, $this->call('PATCH', 'glba', ['chosen' => true])[0]);
        $this->assertFalse(Settings::has(Settings::CHOSEN_BASELINE));
    }

    public function testTheReportNamesDecisionsThatNeedAReason(): void
    {
        $this->coverServices();
        DB::table('service')->insert(['id' => 10, 'name' => 'crm', 'type' => 'mysql']);
        $this->column(10, 'claims', 'diagnosis', 'masked', 'special_category');
        $this->column(10, 'claims', 'room', 'clear', null, 'admin');
        $this->column(10, 'items', 'color', 'clear', null, 'admin');
        $this->actAs(1, true);
        $report = $this->call('GET', 'hipaa/report')[1];
        $this->assertSame(['crm.claims.room' => true, 'crm.items.color' => false], array_column($report['masking']['marked_not_sensitive']['entries'], 'reason_needed', 'column'));
        $this->assertSame([null, 'no_log'], [$report['reads']['real'], $report['reads']['not_known_reason']]);
    }
}
