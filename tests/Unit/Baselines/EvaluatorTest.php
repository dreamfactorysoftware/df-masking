<?php

namespace DreamFactory\Core\Masking\Tests\Unit\Baselines;

use DreamFactory\Core\Masking\Baselines\BaselineRegistry;
use DreamFactory\Core\Masking\Baselines\Checks;
use DreamFactory\Core\Masking\Baselines\Evaluator;
use DreamFactory\Core\Masking\Baselines\Readers;
use DreamFactory\Core\Masking\Baselines\State;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/** Check logic on hand-built snapshots (no database). */
final class EvaluatorTest extends TestCase
{
    private const NOW = 1_800_000_000;

    /** A well-run instance: every DreamFactory-owned control passes. */
    public static function good(array $override = []): State
    {
        $args = array_replace([
            'now' => self::NOW,
            'mode' => 'on',
            'ai' => 'masked',
            'adminsMode' => 'selected',
            'formats' => ['date_of_birth' => 'year', 'card_number' => 'last4'],
            'grants' => [['admin_id' => 2, 'name' => 'Priya Shah', 'email' => 'priya@example.test', 'expires_at' => self::NOW + 3600]],
            'roles' => [['role_id' => 3, 'name' => 'support', 'enabled' => true, 'scope' => 'except_restricted']],
            'rules' => [],
            'verdicts' => ['masked' => 40, 'review' => 0, 'clear' => 200],
            'adminCleared' => ['gender' => 1],
            'covered' => [
                ['id' => 1, 'name' => 'crm', 'label' => 'CRM', 'type' => 'pgsql', 'created_at' => self::NOW - 90 * 86400, 'last_scan_at' => self::NOW - 86400],
            ],
            'platform' => [
                'app_url_https' => true,
                'request_secure' => null,
                'debug' => false,
                'jwt_ttl' => 15,
                'jwt_refresh_ttl' => 15,
                'forever_sessions' => false,
                'cors_wildcard' => 0,
                'limits_installed' => true,
                'limits_active' => 2,
                'logger_installed' => true,
                'logstash_events' => 2,
                'logged_reads' => ['crm' => true],
                'mongo_logs' => false,
                'compliance_installed' => true,
                'service_reports' => true,
                'root_admin' => true,
                'open_registration' => [],
                'activity_retention_days' => 400,
            ],
            'adopted' => [],
            'uncovered' => [],
            'admins' => [
                ['id' => 1, 'name' => 'Alex Admin', 'last_login_at' => self::NOW - 86400, 'created_at' => self::NOW - 400 * 86400],
                ['id' => 2, 'name' => 'Priya Shah', 'last_login_at' => null, 'created_at' => self::NOW - 10 * 86400],
            ],
        ], $override);

        return new State(...$args);
    }

    public static function fresh(array $override = []): State
    {
        return new State(...array_replace([
            'now' => self::NOW,
            'covered' => [['id' => 1, 'name' => 'crm', 'label' => 'CRM', 'type' => 'pgsql', 'created_at' => self::NOW - 86400, 'last_scan_at' => null]],
            'platform' => [
                'app_url_https' => false, 'request_secure' => null, 'debug' => false, 'jwt_ttl' => 1440,
                'jwt_refresh_ttl' => 20160,
                'forever_sessions' => false, 'cors_wildcard' => 1, 'limits_installed' => true, 'limits_active' => 0,
                'logger_installed' => true, 'logstash_events' => 0, 'logged_reads' => ['crm' => false], 'mongo_logs' => false,
                'compliance_installed' => true, 'service_reports' => true, 'root_admin' => false,
                'open_registration' => [], 'activity_retention_days' => 400,
            ],
        ], $override));
    }

    private static function control(string $baselineId, string $check, State $state): array
    {
        foreach (Evaluator::controls(BaselineRegistry::get($baselineId), $state) as $control) {
            if ($control['id'] === $check) {
                return $control;
            }
        }
        throw new \RuntimeException("$baselineId has no $check");
    }

    public static function baselineIds(): array
    {
        return array_combine(BaselineRegistry::ids(), array_map(fn ($id) => [$id], BaselineRegistry::ids()));
    }

    /** Where it could not be read who gets real values, nothing is said to be met. */
    public function testWhoGetsRealValuesIsNotKnown(): void
    {
        foreach (['masking.mode', 'access.ai', 'access.roles_restricted'] as $check) {
            $this->assertSame('unknown', self::control('hipaa', $check, self::good(['realReaders' => null]))['code'], $check);
        }
    }

    public function testExceptionsWithAndWithoutAReason(): void
    {
        $reader = static fn (string $name, array $open): array => ['way' => 'key', 'name' => $name, 'role' => $name, 'places' => ['a' => 'identity', 'b' => 'identity'], 'open' => $open];
        $some = self::control('hipaa', 'masking.mode', self::good(['realReaders' => [$reader('Web', []), $reader('Shop', ['b' => 'identity'])]]));
        $this->assertSame(['fail', 'real_without_reason', ['callers' => 1, 'columns' => 1, 'with_reason' => 1]], [$some['status'], $some['code'], $some['params']]);
        $this->assertStringContainsString('Shop. 1 more has a recorded reason.', $some['detail']);
        $all = self::control('hipaa', 'masking.mode', self::good(['realReaders' => [$reader('Web', []), $reader('Shop', [])]]));
        $this->assertSame(['pass', ['callers' => 2, 'columns' => 2]], [$all['status'], $all['params']]);
    }

    #[DataProvider('baselineIds')]
    public function testWellRunInstancePassesEveryCheck(string $id): void
    {
        $controls = Evaluator::controls(BaselineRegistry::get($id), self::good());
        foreach ($controls as $control) {
            // The reads are in Logstash here: how long the request log is kept does not matter.
            $expected = Checks::isManual($control['id']) ? 'manual' : ($control['id'] === Checks::PLATFORM_REQUEST_LOG_RETENTION ? 'na' : 'pass');
            $this->assertSame($expected, $control['status'], "$id {$control['id']}: {$control['detail']}");
            $this->assertSame(['kind' => 'none', 'route' => null], $control['fix']);
            $this->assertIsString($control['detail']);
        }
        $score = Evaluator::score($controls);
        $this->assertSame(0, $score['fail']);
        $this->assertSame($score['pass'] + $score['manual'], $score['total']);
    }

    public function testUndecidedColumnsAreTheirOwnOpenItem(): void
    {
        $state = self::good(['undecided' => 7]);
        $this->assertSame('pass', self::control('hipaa', Checks::MASKING_REVIEW, $state)['status']);
        $c = self::control('hipaa', Checks::MASKING_UNDECIDED, $state);
        $this->assertSame(['fail', 'undecided', ['count' => 7]], [$c['status'], $c['code'], $c['params']]);
        $this->assertSame('The scan recognized nothing in 7 columns, and nobody has decided about them yet.', $c['detail']);
        $this->assertSame('Columns nobody has confirmed as not personal', $c['open_title']);
        $this->assertSame('Columns are waiting for review', Checks::openTitle(Checks::MASKING_REVIEW, 'review'));
        $this->assertSame(['kind' => 'link', 'route' => '/api-security/data-masking?filter=unchecked'], $c['fix']);
        $this->assertSame('unknown', self::control('hipaa', Checks::MASKING_UNDECIDED, self::good(['undecided' => null]))['code']);
    }

    public function testUndecidedColumnsSayWhichWereNotChecked(): void
    {
        $c = self::control('hipaa', Checks::MASKING_UNDECIDED, self::good(['undecided' => 9, 'unchecked' => ['key_column' => 4, 'no_values' => 2]]));
        $this->assertSame(['count' => 9, 'key_column' => 4, 'no_values' => 2], $c['params']);
        $this->assertStringEndsWith(' Values not checked: 6 (key columns, or too few values).', $c['detail']);
    }

    public function testADecisionWithoutTheReasonItNeedsIsOpen(): void
    {
        $c = self::control('hipaa', Checks::MASKING_UNDECIDED, self::good(['withoutReason' => 2]));
        $this->assertSame(['fail', 'no_reason', ['count' => 2]], [$c['status'], $c['code'], $c['params']]);
        $this->assertStringStartsWith('2 columns are marked not personal without a reason', $c['detail']);
        $this->assertSame(['kind' => 'link', 'route' => '/api-security/data-masking?filter=clear'], $c['fix']);

        $c = self::control('hipaa', Checks::MASKING_UNDECIDED, self::good(['undecided' => 3, 'withoutReason' => 1]));
        $this->assertSame(['undecided', ['count' => 3, 'no_reason' => 1]], [$c['code'], $c['params']]);
        $this->assertStringContainsString('1 column is marked not personal without a reason', $c['detail']);
        $this->assertSame('unknown', self::control('hipaa', Checks::MASKING_UNDECIDED, self::good(['withoutReason' => null]))['code']);

        // The check about these decisions does not pass beside it.
        $c = self::control('hipaa', Checks::MASKING_CLASSES, self::good(['withoutReason' => 1]));
        $this->assertSame(['fail', 'no_reason', ['count' => 1]], [$c['status'], $c['code'], $c['params']]);
        $this->assertSame('pass', self::control('hipaa', Checks::MASKING_CLASSES, self::good())['status']);
    }

    public function testRolesMaskedInEveryModeAreCounted(): void
    {
        $roles = [['role_id' => 3, 'name' => 'support', 'enabled' => false, 'scope' => 'except_restricted', 'enforce' => true]];
        $c = self::control('hipaa', Checks::MASKING_MODE, self::good(['mode' => 'off', 'roles' => $roles, 'keys' => ['masked' => 3, 'total' => 5]]));
        $this->assertSame(['fail', 'off'], [$c['status'], $c['code']]);
        $this->assertSame('Masking is off: values are masked only for 1 role. 3 of 5 keys masked.', $c['detail']);
        $this->assertSame(['roles_masked' => 1, 'keys_masked' => 3, 'keys' => 5], $c['params']);
        $c = self::control('hipaa', Checks::MASKING_MODE, self::good(['mode' => 'preview', 'roles' => $roles]));
        $this->assertSame('New keys get real values: values are masked only for 1 role.', $c['detail']);
        $c = self::control('hipaa', Checks::MASKING_REVIEW, self::good(['mode' => 'off', 'roles' => $roles, 'verdicts' => ['masked' => 1, 'review' => 3, 'clear' => 0]]));
        $this->assertSame('3 columns wait for review (masked only for single roles: masking is off).', $c['detail']);
        $this->assertSame('pass', self::control('hipaa', Checks::MASKING_MODE, self::good(['roles' => $roles]))['status']);
    }

    #[DataProvider('baselineIds')]
    public function testFreshInstanceFailsWithFixes(string $id): void
    {
        $controls = Evaluator::controls(BaselineRegistry::get($id), self::fresh());
        $byId = array_column($controls, null, 'id');
        $this->assertSame('fail', $byId[Checks::MASKING_MODE]['status']);
        $this->assertSame('apply', $byId[Checks::MASKING_MODE]['fix']['kind']);
        // The defaults are right, but with masking Off nobody gets masked values.
        foreach ([Checks::ACCESS_AI, Checks::ACCESS_ADMINS_ALL] as $check) {
            $this->assertSame('fail', $byId[$check]['status']);
            $this->assertSame(['kind' => 'link', 'route' => '/api-security/data-masking'], $byId[$check]['fix']);
        }
        $this->assertSame('fail', $byId[Checks::PLATFORM_HTTPS]['status']);
        $this->assertSame('none', $byId[Checks::PLATFORM_HTTPS]['fix']['kind']);
        if (isset($byId[Checks::MASKING_SCANNED])) {
            $this->assertSame('fail', $byId[Checks::MASKING_SCANNED]['status']);
            $this->assertSame(['kind' => 'link', 'route' => '/api-security/data-masking'], $byId[Checks::MASKING_SCANNED]['fix']);
        }
        if (isset($byId[Checks::PLATFORM_ROOT_ADMIN])) {
            $this->assertSame('fail', $byId[Checks::PLATFORM_ROOT_ADMIN]['status']);
        }
        foreach ($controls as $control) {
            $this->assertContains($control['status'], ['pass', 'fail', 'manual', 'na']);
            if ($control['status'] === 'fail') {
                $this->assertContains($control['fix']['kind'], ['apply', 'link', 'none']);
            }
        }
    }

    public function testMaskingMode(): void
    {
        $this->assertSame('fail', self::control('hipaa', Checks::MASKING_MODE, self::good(['mode' => 'preview']))['status']);
        $this->assertStringContainsString('New keys get real values', self::control('hipaa', Checks::MASKING_MODE, self::good(['mode' => 'preview']))['detail']);
        $this->assertSame('fail', self::control('hipaa', Checks::MASKING_MODE, self::good(['mode' => 'off']))['status']);
        $this->assertSame('pass', self::control('hipaa', Checks::MASKING_MODE, self::good(['mode' => 'on']))['status']);
    }

    public static function baselinesInEveryMode(): array
    {
        $out = [];
        foreach (BaselineRegistry::ids() as $id) {
            foreach (['off', 'preview', 'on'] as $mode) {
                $out["$id $mode"] = [$id, $mode];
            }
        }

        return $out;
    }

    /**
     * On an instance where every setting is right, only the masking mode changes: the checks
     * about what callers get to see pass with masking On and fail otherwise; all others keep
     * their status and detail.
     */
    #[DataProvider('baselinesInEveryMode')]
    public function testChecksAboutWhatCallersSeePassOnlyWithMaskingOn(string $id, string $mode): void
    {
        $on = array_column(Evaluator::controls(BaselineRegistry::get($id), self::good()), null, 'id');
        $now = array_column(Evaluator::controls(BaselineRegistry::get($id), self::good(['mode' => $mode])), null, 'id');
        $end = $mode === 'preview'
            ? ', but new keys get real values: nothing is masked yet.'
            : ', but masking is off: values are not masked.';
        $dependent = 0;
        foreach ($now as $check => $control) {
            if ($mode === 'on' || Checks::isManual($check)) {
                $this->assertSame($on[$check], $control);
                continue;
            }
            if ($check === Checks::MASKING_MODE) {
                $this->assertSame('fail', $control['status']);
                continue;
            }
            if (Checks::prepared($check) === null) {
                $this->assertSame($on[$check], $control, "$check does not depend on the mode");
                continue;
            }
            $dependent++;
            $this->assertSame('pass', $on[$check]['status'], $check);
            $this->assertSame('fail', $control['status'], $check);
            $this->assertSame(Checks::prepared($check) . $end, $control['detail']);
            $this->assertSame(['kind' => 'link', 'route' => '/api-security/data-masking'], $control['fix']);
        }
        if ($mode !== 'on') {
            $this->assertGreaterThanOrEqual(3, $dependent, "$id has checks about what callers see");
        }
    }

    public function testTheModeSentenceReadsWell(): void
    {
        $detail = fn (string $check, string $mode) => self::control('hipaa', $check, self::good(['mode' => $mode]))['detail'];
        $this->assertSame('Masking for AI and MCP sessions is prepared, but new keys get real values: nothing is masked yet.', $detail(Checks::ACCESS_AI, 'preview'));
        $this->assertSame('Masking for admins is prepared, but masking is off: values are not masked.', $detail(Checks::ACCESS_ADMINS_ALL, 'off'));
        $this->assertSame('A super admin is designated, but new keys get real values: nothing is masked yet.', $detail(Checks::PLATFORM_ROOT_ADMIN, 'preview'));
        $this->assertSame('Masking is off.', $detail(Checks::MASKING_MODE, 'off'));
    }

    /** A wrong setting is named and fixed first, whatever the mode is. */
    #[DataProvider('baselinesInEveryMode')]
    public function testAWrongSettingKeepsItsDetailAndFixInEveryMode(string $id, string $mode): void
    {
        $wrong = [
            'ai' => 'same_as_admins', 'adminsMode' => 'all', 'formats' => ['date_of_birth' => 'token', 'card_number' => 'token'],
            'roles' => [['role_id' => 3, 'name' => 'support', 'enabled' => true, 'scope' => 'all']],
        ];
        $on = array_column(Evaluator::controls(BaselineRegistry::get($id), self::good($wrong)), null, 'id');
        $now = array_column(Evaluator::controls(BaselineRegistry::get($id), self::good($wrong + ['mode' => $mode])), null, 'id');
        foreach ([Checks::ACCESS_AI, Checks::ACCESS_ADMINS_ALL, Checks::ACCESS_GRANT_EXPIRY, Checks::ACCESS_ROLES_RESTRICTED, Checks::MASKING_FORMAT] as $check) {
            if (isset($now[$check])) {
                $this->assertSame('fail', $now[$check]['status'], $check);
                $this->assertSame($on[$check], $now[$check], $check);
            }
        }
        // A check that does not apply stays 'na' in every mode.
        $noFormats = ['apply' => []] + BaselineRegistry::get($id);
        $this->assertSame('na', Evaluator::control(['id' => Checks::MASKING_FORMAT, 'title' => 't', 'refs' => []], $noFormats, self::good(['mode' => $mode]))['status']);
    }

    public function testReviewDetailFollowsTheMode(): void
    {
        $detail = fn (string $mode) => self::control('hipaa', Checks::MASKING_REVIEW, self::good([
            'mode' => $mode, 'verdicts' => ['masked' => 1, 'review' => 3, 'clear' => 0],
        ]))['detail'];
        $this->assertSame('3 columns wait for review (masked until decided).', $detail('on'));
        $this->assertSame('3 columns wait for review (not masked yet: new keys get real values).', $detail('preview'));
        $this->assertSame('3 columns wait for review (not masked: masking is off).', $detail('off'));
    }

    private static function emptyDatabase(array $override = []): array
    {
        return $override + ['id' => 7, 'name' => 'local', 'label' => 'Local', 'type' => 'sqlite', 'created_at' => null, 'last_scan_at' => null, 'empty' => true];
    }

    /** A database without tables is nothing to scan: alone, the checks about scanned columns do not apply. */
    #[DataProvider('baselineIds')]
    public function testAnInstanceWithOnlyAnEmptyDatabaseHasNothingToScan(string $id): void
    {
        $none = ['verdicts' => ['masked' => 0, 'review' => 0, 'clear' => 0], 'adminCleared' => []];
        foreach ([['covered' => [self::emptyDatabase()]], ['covered' => [self::emptyDatabase(['last_scan_at' => self::NOW - 90 * 86400])]], ['covered' => []]] as $covered) {
            $controls = Evaluator::controls(BaselineRegistry::get($id), self::good($none + $covered));
            foreach ($controls as $control) {
                if (in_array($control['id'], [Checks::MASKING_SCANNED, Checks::MASKING_REVIEW, Checks::MASKING_CLASSES], true)) {
                    $this->assertSame('na', $control['status'], $control['id']);
                    $this->assertSame(['kind' => 'none', 'route' => null], $control['fix']);
                }
            }
            $score = Evaluator::score($controls);
            $this->assertSame(count(array_filter($controls, fn ($c) => $c['status'] !== 'na')), $score['total'], 'na is not scored');
        }
    }

    public function testEmptyDatabasesAreNamedButNotCounted(): void
    {
        $crm = self::good()->covered[0];
        $c = self::control('hipaa', Checks::MASKING_SCANNED, self::good(['covered' => [self::emptyDatabase()]]));
        $this->assertSame('Nothing to scan in Local (no tables yet).', $c['detail']);
        $c = self::control('hipaa', Checks::MASKING_REVIEW, self::good(['verdicts' => ['masked' => 0, 'review' => 0, 'clear' => 0], 'covered' => [self::emptyDatabase()]]));
        $this->assertSame('No database has tables yet, so there are no columns to check.', $c['detail']);

        $c = self::control('hipaa', Checks::MASKING_SCANNED, self::good(['covered' => [$crm, self::emptyDatabase()]]));
        $this->assertSame('pass', $c['status']);
        $this->assertSame('The SQL service was scanned in the last 30 days. Nothing to scan in Local (no tables yet).', $c['detail']);
        $this->assertSame('pass', self::control('hipaa', Checks::MASKING_MODE, self::good(['covered' => [$crm, self::emptyDatabase()]]))['status']);

        // The other databases are still judged on their own.
        $stale = ['last_scan_at' => null] + $crm;
        $c = self::control('hipaa', Checks::MASKING_SCANNED, self::good(['covered' => [$stale, self::emptyDatabase()]]));
        $this->assertSame('fail', $c['status']);
        $this->assertSame('1 of 1 SQL services not scanned in the last 30 days: CRM.', $c['detail']);
        $this->assertSame('No database has been scanned yet, so no column is classified.',
            self::control('hipaa', Checks::MASKING_REVIEW, self::good(['covered' => [$stale, self::emptyDatabase()]]))['detail']);
        // Databases Data Masking cannot scan stay a hand check.
        $c = self::control('hipaa', Checks::MASKING_SCANNED, self::good(['covered' => [self::emptyDatabase()],
            'uncovered' => [['id' => 9, 'name' => 'mongo', 'label' => 'Mongo', 'type' => 'mongodb']]]));
        $this->assertSame('manual', $c['status']);
        // Columns stored for a service that is turned off now are still counted: there is something to check.
        foreach ([Checks::MASKING_REVIEW => 'No columns waiting for review.',
                     Checks::MASKING_CLASSES => 'No column detected as protected data (score 70 or more) is marked not personal.'] as $check => $detail) {
            $c = self::control('hipaa', $check, self::good(['covered' => [self::emptyDatabase()], 'verdicts' => ['masked' => 4, 'review' => 0, 'clear' => 0], 'adminCleared' => []]));
            $this->assertSame(['pass', $detail], [$c['status'], $c['detail']], $check);
        }
        $c = self::control('hipaa', Checks::MASKING_REVIEW, self::good(['covered' => [self::emptyDatabase()], 'verdicts' => ['masked' => 0, 'review' => 2, 'clear' => 0]]));
        $this->assertSame('fail', $c['status']);
    }

    public function testScanned(): void
    {
        $stale = self::good(['covered' => [
            ['id' => 1, 'name' => 'crm', 'label' => 'CRM', 'type' => 'pgsql', 'created_at' => null, 'last_scan_at' => self::NOW - 31 * 86400],
            ['id' => 2, 'name' => 'hr', 'label' => 'HR', 'type' => 'sqlsrv', 'created_at' => null, 'last_scan_at' => self::NOW - 29 * 86400],
            ['id' => 3, 'name' => 'legacy', 'label' => 'Legacy', 'type' => 'sqlite', 'created_at' => null, 'last_scan_at' => null],
        ]]);
        $c = self::control('soc2', Checks::MASKING_SCANNED, $stale);
        $this->assertSame('fail', $c['status']);
        $this->assertSame('2 of 3 SQL services not scanned in the last 30 days: CRM, Legacy.', $c['detail']);

        $this->assertSame('na', self::control('soc2', Checks::MASKING_SCANNED, self::good(['covered' => []]))['status']);
        $unknown = self::control('soc2', Checks::MASKING_SCANNED, self::good(['covered' => null]));
        $this->assertSame('fail', $unknown['status']);
        $this->assertStringContainsString('Could not be checked', $unknown['detail']);
    }

    public function testReviewQueue(): void
    {
        $c = self::control('gdpr', Checks::MASKING_REVIEW, self::good(['verdicts' => ['masked' => 1, 'review' => 12, 'clear' => 0]]));
        $this->assertSame('fail', $c['status']);
        $this->assertSame('12 columns wait for review (masked until decided).', $c['detail']);
        $this->assertSame(['kind' => 'link', 'route' => '/api-security/data-masking?filter=review'],
            self::control('gdpr', Checks::MASKING_REVIEW, self::good(['verdicts' => ['masked' => 1, 'review' => 12, 'clear' => 0]]))['fix']);
        $this->assertSame('1 column waits for review (masked until decided).',
            self::control('gdpr', Checks::MASKING_REVIEW, self::good(['verdicts' => ['masked' => 1, 'review' => 1, 'clear' => 0]]))['detail']);
    }

    public function testProtectedClassesDependOnTheBaseline(): void
    {
        $state = self::good(['adminCleared' => ['special_category' => 2, 'email' => 5]]);
        $hipaa = self::control('hipaa', Checks::MASKING_CLASSES, $state);
        $this->assertSame('fail', $hipaa['status']);
        $this->assertSame('7 columns detected as Email, Health & special category (score 70 or more) are marked not personal.', $hipaa['detail']);
        $this->assertSame('/api-security/data-masking?filter=clear', $hipaa['fix']['route']);
        $this->assertSame('pass', self::control('pci_dss', Checks::MASKING_CLASSES, $state)['status']);
        $soc2 = self::control('soc2', Checks::MASKING_CLASSES, $state);
        $this->assertSame('2 columns detected as Health & special category (score 70 or more) are marked not personal.', $soc2['detail']);
    }

    public function testFormats(): void
    {
        $c = self::control('hipaa', Checks::MASKING_FORMAT, self::good(['formats' => ['date_of_birth' => 'token']]));
        $this->assertSame('fail', $c['status']);
        $this->assertSame('Date of birth uses Token (allowed: Year only, Redact, Null).', $c['detail']);
        $this->assertSame('apply', $c['fix']['kind']);
        // Missing row = catalog default (year).
        $this->assertSame('pass', self::control('hipaa', Checks::MASKING_FORMAT, self::good(['formats' => []]))['status']);
        $this->assertSame('pass', self::control('pci_dss', Checks::MASKING_FORMAT, self::good(['formats' => ['card_number' => 'redact']]))['status']);
    }

    public function testGrantExpiry(): void
    {
        $grant = fn (?int $expires) => ['admin_id' => 2, 'name' => 'Priya', 'email' => null, 'expires_at' => $expires];

        $this->assertSame('pass', self::control('hipaa', Checks::ACCESS_GRANT_EXPIRY, self::good(['grants' => [$grant(self::NOW + 8 * 3600)]]))['status']);
        $over = self::control('hipaa', Checks::ACCESS_GRANT_EXPIRY, self::good(['grants' => [$grant(self::NOW + 9 * 3600), $grant(null)]]));
        $this->assertSame('fail', $over['status']);
        $this->assertSame('2 grants last longer than 8 hours (1 with no end date).', $over['detail']);
        $this->assertSame('1 grant lasts longer than 8 hours (no end date).',
            self::control('hipaa', Checks::ACCESS_GRANT_EXPIRY, self::good(['grants' => [$grant(null)]]))['detail']);
        // 9 hours is fine for a 24 hour baseline.
        $this->assertSame('pass', self::control('soc2', Checks::ACCESS_GRANT_EXPIRY, self::good(['grants' => [$grant(self::NOW + 9 * 3600)]]))['status']);
        // Grants only matter in "selected" mode.
        $this->assertSame('pass', self::control('hipaa', Checks::ACCESS_GRANT_EXPIRY, self::good(['adminsMode' => 'none', 'grants' => [$grant(null)]]))['status']);
        $all = self::control('hipaa', Checks::ACCESS_GRANT_EXPIRY, self::good(['adminsMode' => 'all']));
        $this->assertSame('fail', $all['status']);
        $this->assertSame('apply', $all['fix']['kind']);
        $this->assertSame('pass', self::control('hipaa', Checks::ACCESS_GRANT_EXPIRY, self::good(['grants' => []]))['status']);
    }

    public function testAdminsAndAi(): void
    {
        $this->assertSame('fail', self::control('cjis', Checks::ACCESS_ADMINS_ALL, self::good(['adminsMode' => 'all']))['status']);
        $this->assertSame('pass', self::control('cjis', Checks::ACCESS_ADMINS_ALL, self::good(['adminsMode' => 'none']))['status']);
        $ai = self::control('cjis', Checks::ACCESS_AI, self::good(['ai' => 'same_as_admins']));
        $this->assertSame('fail', $ai['status']);
        $this->assertSame('apply', $ai['fix']['kind']);
    }

    public function testSingleColumnsWithRealValues(): void
    {
        $real = static fn (string $key, string $name, int $restricted = 0) => self::good(['realColumns' => [$key => ['name' => $name, 'columns' => 2, 'restricted' => $restricted]]]);
        $ai = self::control('cjis', Checks::ACCESS_AI, $real('role:3:ai', 'support'));
        $this->assertSame(['fail', 'some_columns', 'AI and MCP sessions get real values of 2 columns.', 'link'], [$ai['status'], $ai['code'], $ai['detail'], $ai['fix']['kind']]);
        $this->assertSame('pass', self::control('cjis', Checks::ACCESS_AI, $real('role:3', 'support'))['status'], 'the people and keys of a role');
        $admins = self::control('cjis', Checks::ACCESS_ADMINS_ALL, $real('admins', 'Administrators'));
        $this->assertSame(['fail', 'some_columns'], [$admins['status'], $admins['code']]);
        $this->assertSame('pass', self::control('hipaa', Checks::ACCESS_ROLES_RESTRICTED, $real('role:3', 'support'))['status']);
        $role = self::control('hipaa', Checks::ACCESS_ROLES_RESTRICTED, $real('role:3', 'support', 1));
        $this->assertSame(['fail', 'some_columns', '1 role sees restricted real values: support.'], [$role['status'], $role['code'], $role['detail']]);
    }

    public function testRoles(): void
    {
        $roles = [
            ['role_id' => 3, 'name' => 'support', 'enabled' => true, 'scope' => 'all'],
            ['role_id' => 4, 'name' => 'billing', 'enabled' => false, 'scope' => 'all'],
            ['role_id' => 5, 'name' => 'analytics', 'enabled' => true, 'scope' => 'except_restricted'],
        ];
        $c = self::control('pci_dss', Checks::ACCESS_ROLES_RESTRICTED, self::good(['roles' => $roles]));
        $this->assertSame('fail', $c['status']);
        $this->assertSame('1 role is set to get restricted real values of any column found later: support.', $c['detail'], 'nobody with it reads one');
        $reader = static fn (string $role): array => ['way' => Readers::KEY, 'name' => 'Key', 'role' => $role, 'places' => ['1|people|ssn' => 'restricted'], 'open' => []];
        foreach (['support' => '1 role sees restricted real values: support.', 'analytics' => '1 role sees restricted real values: analytics. 1 role is set to get restricted real values of any column found later: support.'] as $role => $detail) {
            $c = self::control('pci_dss', Checks::ACCESS_ROLES_RESTRICTED, self::good(['roles' => $roles, 'realReaders' => [$reader($role)]]));
            $this->assertSame(['fail', $detail], [$c['status'], $c['detail']]);
        }
    }

    public function testPlatformChecks(): void
    {
        $p = self::good()->platform;
        $with = fn (array $changes) => self::good(['platform' => array_replace($p, $changes)]);

        $this->assertSame('fail', self::control('pci_dss', Checks::PLATFORM_HTTPS, $with(['app_url_https' => false]))['status']);
        $this->assertSame('pass', self::control('pci_dss', Checks::PLATFORM_HTTPS, $with(['app_url_https' => false, 'request_secure' => true]))['status']);
        $this->assertSame('fail', self::control('pci_dss', Checks::PLATFORM_DEBUG, $with(['debug' => true]))['status']);

        $ttl = self::control('pci_dss', Checks::PLATFORM_SESSION_TTL, $with(['jwt_ttl' => 1440]));
        $this->assertSame('fail', $ttl['status']);
        $this->assertSame('Session tokens last 1440 minutes. Set DF_JWT_TTL to 15 or less.', $ttl['detail']);
        $this->assertSame('fail', self::control('pci_dss', Checks::PLATFORM_SESSION_TTL, $with(['jwt_ttl' => null]))['status']);
        $this->assertSame('fail', self::control('pci_dss', Checks::PLATFORM_SESSION_TTL, $with(['forever_sessions' => true]))['status']);
        $this->assertSame('pass', self::control('hipaa', Checks::PLATFORM_SESSION_TTL, $with(['jwt_ttl' => 60, 'jwt_refresh_ttl' => 60]))['status']);

        $this->assertSame('fail', self::control('soc2', Checks::PLATFORM_CORS, $with(['cors_wildcard' => 2]))['status']);
        $this->assertSame('/system-settings/config/cors', self::control('soc2', Checks::PLATFORM_CORS, $with(['cors_wildcard' => 2]))['fix']['route']);
        $this->assertSame('fail', self::control('soc2', Checks::PLATFORM_CORS, $with(['cors_wildcard' => null]))['status']);

        $this->assertSame('fail', self::control('soc2', Checks::PLATFORM_RATE_LIMIT, $with(['limits_active' => 0]))['status']);
        $this->assertSame('fail', self::control('soc2', Checks::PLATFORM_RATE_LIMIT, $with(['limits_installed' => false, 'limits_active' => null]))['status']);

        $audit = self::control('hipaa', Checks::PLATFORM_AUDIT, $with(['logstash_events' => 0, 'logged_reads' => ['crm' => false]]));
        $this->assertSame('fail', $audit['status']);
        $this->assertStringContainsString('Only service changes', $audit['detail']);
        $this->assertSame('pass', self::control('hipaa', Checks::PLATFORM_AUDIT, $with(['logged_reads' => ['crm' => false], 'mongo_logs' => true]))['status']);
        $this->assertSame('fail', self::control('hipaa', Checks::PLATFORM_AUDIT, $with(['logstash_events' => null, 'logger_installed' => false, 'logged_reads' => ['crm' => false], 'service_reports' => false]))['status']);
        $this->assertSame('fail', self::control('hipaa', Checks::PLATFORM_AUDIT, $with(['logged_reads' => null]))['status'], 'unknown');

        $this->assertSame('fail', self::control('soc2', Checks::PLATFORM_ROOT_ADMIN, $with(['root_admin' => false]))['status']);
    }

    public function testLastScanRule(): void
    {
        $t = self::NOW;
        // A scan of the service, or its columns' scanned_at, whichever is later.
        $this->assertSame($t, State::lastScan($t, $t - 10, 5, null, null));
        $this->assertSame($t, State::lastScan(null, $t, 5, $t + 99, null));
        // Full scans only count for services with no stored columns, and only after creation.
        $this->assertNull(State::lastScan(null, null, 3, $t, $t - 50), 'columns stored but never sampled');
        $this->assertSame($t, State::lastScan(null, null, 0, $t, $t - 50));
        $this->assertNull(State::lastScan(null, null, 0, $t, $t + 50), 'service created after the full scan');
        $this->assertNull(State::lastScan(null, null, 0, null, null));
    }

    public function testScoreExcludesNotApplicable(): void
    {
        $controls = [
            ['status' => 'pass'], ['status' => 'fail'], ['status' => 'manual'], ['status' => 'na'], ['status' => 'pass'],
        ];
        $this->assertSame(['pass' => 2, 'fail' => 1, 'manual' => 1, 'total' => 4], Evaluator::score($controls));
    }

    public function testManualItems(): void
    {
        $c = self::control('pci_dss', 'manual.no_sad', self::fresh());
        $this->assertSame('manual', $c['status']);
        $this->assertSame(['PCI DSS 3.3.1'], $c['refs']);
        $this->assertNotEmpty($c['detail']);
        $this->assertSame(['kind' => 'none', 'route' => null], $c['fix']);
    }

    public function testDetailsLeaveNoNameOut(): void
    {
        $roles = [];
        foreach (['a', 'b', 'c', 'd', 'e'] as $i => $name) {
            $roles[] = ['role_id' => $i, 'name' => $name, 'enabled' => true, 'scope' => 'all'];
        }
        $c = self::control('hipaa', Checks::ACCESS_ROLES_RESTRICTED, self::good(['roles' => $roles, 'realReaders' => null]));
        $this->assertSame('5 roles see restricted real values: a, b, c, d, e.', $c['detail']);
    }

    // ------------------------------------------------------------------------------------------
    // Evaluator edge cases
    // ------------------------------------------------------------------------------------------

    /**
     * With nothing scanned, nothing is classified and nothing is masked, so masking.mode,
     * masking.review and masking.classes must not pass (before: 8/13 HIPAA checks passed with an
     * empty inventory, including "PHI is masked in API responses").
     */
    #[DataProvider('baselineIds')]
    public function testMaskingChecksNeverPassBeforeTheFirstScan(string $id): void
    {
        $never = self::good([
            'verdicts' => ['masked' => 0, 'review' => 0, 'clear' => 0],
            'adminCleared' => [],
            'covered' => [
                ['id' => 1, 'name' => 'crm', 'label' => 'CRM', 'type' => 'pgsql', 'created_at' => self::NOW - 86400, 'last_scan_at' => null],
                ['id' => 2, 'name' => 'hr', 'label' => 'HR', 'type' => 'mysql', 'created_at' => self::NOW - 86400, 'last_scan_at' => null],
            ],
        ]);
        $byId = array_column(Evaluator::controls(BaselineRegistry::get($id), $never), null, 'id');
        foreach ([Checks::MASKING_MODE, Checks::MASKING_REVIEW, Checks::MASKING_CLASSES, Checks::MASKING_SCANNED] as $check) {
            if (!isset($byId[$check])) {
                continue;
            }
            $this->assertSame('fail', $byId[$check]['status'], "$id $check");
            $this->assertSame(['kind' => 'link', 'route' => '/api-security/data-masking'], $byId[$check]['fix'], "$id $check is fixed by a scan");
        }
        $this->assertSame('Masking is on, but no database has been scanned yet.', $byId[Checks::MASKING_MODE]['detail']);
        if (isset($byId[Checks::MASKING_REVIEW])) {
            $this->assertSame('No database has been scanned yet, so no column is classified.', $byId[Checks::MASKING_REVIEW]['detail']);
        }
    }

    public function testModeOnFailsWhileADatabaseWasNeverScanned(): void
    {
        $state = self::good(['covered' => [
            ['id' => 1, 'name' => 'crm', 'label' => 'CRM', 'type' => 'pgsql', 'created_at' => null, 'last_scan_at' => self::NOW - 86400],
            ['id' => 2, 'name' => 'warehouse', 'label' => 'Warehouse', 'type' => 'mysql', 'created_at' => null, 'last_scan_at' => null],
        ]]);
        $mode = self::control('hipaa', Checks::MASKING_MODE, $state);
        $this->assertSame('fail', $mode['status']);
        $this->assertSame('Masking is on, but 1 database has never been scanned: Warehouse.', $mode['detail']);
        $this->assertSame(['partly_scanned', 'Some databases have not been scanned'], [$mode['code'], $mode['open_title']]);
        $this->assertSame('link', $mode['fix']['kind']);
        // Review and class checks still judge what was scanned.
        $this->assertSame('pass', self::control('hipaa', Checks::MASKING_REVIEW, $state)['status']);
        // Preview stays an Apply fix.
        $this->assertSame('apply', self::control('hipaa', Checks::MASKING_MODE, self::good(['mode' => 'preview']))['fix']['kind']);
    }

    /**
     * A database the last scan could not read is not scanned (before: an unreadable,
     * empty service passed "All databases scanned" after any successful full scan).
     */
    public function testAServiceTheLastScanCouldNotReadFailsTheScanCheck(): void
    {
        $state = self::good(['covered' => [
            ['id' => 1, 'name' => 'crm', 'label' => 'CRM', 'type' => 'pgsql', 'created_at' => null, 'last_scan_at' => self::NOW - 3600, 'scan_error' => null],
            ['id' => 2, 'name' => 'warehouse', 'label' => 'Warehouse', 'type' => 'mysql', 'created_at' => null, 'last_scan_at' => null, 'scan_error' => 'Could not connect (SQLSTATE HY000)'],
            ['id' => 3, 'name' => 'legacy', 'label' => 'Legacy', 'type' => 'sqlite', 'created_at' => null, 'last_scan_at' => self::NOW - 40 * 86400, 'scan_error' => null],
        ]]);
        $c = self::control('hipaa', Checks::MASKING_SCANNED, $state);
        $this->assertSame('fail', $c['status']);
        $this->assertSame("The last scan couldn't read Warehouse. 1 of 3 SQL services not scanned in the last 30 days: Legacy.", $c['detail']);

        // Scanned successfully before, but the latest attempt failed: still a failure.
        $state = self::good(['covered' => [
            ['id' => 2, 'name' => 'warehouse', 'label' => 'Warehouse', 'type' => 'mysql', 'created_at' => null, 'last_scan_at' => self::NOW - 86400, 'scan_error' => 'Login failed (SQLSTATE 28000)'],
        ]]);
        $this->assertSame("The last scan couldn't read Warehouse.", self::control('pci_dss', Checks::MASKING_SCANNED, $state)['detail']);
    }

    /** Databases Data Masking cannot scan make "All databases scanned" a hand check. */
    public function testUncoveredDatabasesAreAHandCheck(): void
    {
        $mongo = [['id' => 9, 'name' => 'mongo', 'label' => 'Mongo', 'type' => 'mongodb']];
        $c = self::control('pci_dss', Checks::MASKING_SCANNED, self::good(['uncovered' => $mongo]));
        $this->assertSame('manual', $c['status']);
        $this->assertSame("The SQL service was scanned in the last 30 days. Data Masking can't scan Mongo: check it by hand.", $c['detail']);
        $this->assertSame(['kind' => 'none', 'route' => null], $c['fix']);

        $only = self::control('gdpr', Checks::MASKING_SCANNED, self::good(['covered' => [], 'uncovered' => $mongo]));
        $this->assertSame('manual', $only['status']);
        $this->assertSame('na', self::control('gdpr', Checks::MASKING_SCANNED, self::good(['covered' => [], 'uncovered' => []]))['status']);
        $this->assertSame('fail', self::control('gdpr', Checks::MASKING_SCANNED, self::good(['uncovered' => null]))['status'], 'unknown');
    }

    /**
     * DreamFactory renews expired tokens without credentials until DF_JWT_REFRESH_TTL
     * after sign-in (default 20160 minutes), so DF_JWT_TTL alone does not end idle sessions
     * (before: jwt_ttl=15 passed PCI DSS 8.2.8).
     */
    public function testSessionCheckBoundsTokenRenewal(): void
    {
        $p = self::good()->platform;
        $with = fn (array $changes) => self::good(['platform' => array_replace($p, $changes)]);

        $c = self::control('pci_dss', Checks::PLATFORM_SESSION_TTL, $with(['jwt_ttl' => 15, 'jwt_refresh_ttl' => 20160]));
        $this->assertSame('fail', $c['status']);
        $this->assertSame('Expired tokens can be renewed without signing in for 20160 minutes. Set DF_JWT_REFRESH_TTL to 15 or less.', $c['detail']);
        $this->assertSame('fail', self::control('cjis', Checks::PLATFORM_SESSION_TTL, $with(['jwt_ttl' => 30, 'jwt_refresh_ttl' => null]))['status']);
        $this->assertSame(
            'Session tokens last 1440 minutes, and expired tokens can be renewed without signing in for 20160 minutes. Set DF_JWT_TTL and DF_JWT_REFRESH_TTL to 30 or less.',
            self::control('cjis', Checks::PLATFORM_SESSION_TTL, $with(['jwt_ttl' => 1440, 'jwt_refresh_ttl' => 20160]))['detail']
        );
        $ok = self::control('cjis', Checks::PLATFORM_SESSION_TTL, $with(['jwt_ttl' => 30, 'jwt_refresh_ttl' => 30]));
        $this->assertSame('pass', $ok['status']);
        $this->assertSame("Tokens last 30 minutes and can't be renewed later than 30 minutes after signing in.", $ok['detail']);
    }

    /**
     * "Access to card data is logged" passes on every baseline only when every covered SQL
     * service's read events are logged; a Logstash service subscribed to one event is not enough.
     */
    #[DataProvider('baselineIds')]
    public function testAuditNeedsReadsOfEveryDatabaseLogged(string $id): void
    {
        $p = self::good()->platform;
        $loginOnly = self::good(['platform' => array_replace($p, ['logstash_events' => 1, 'logged_reads' => ['crm' => false]])]);
        $c = self::control($id, Checks::PLATFORM_AUDIT, $loginOnly);
        $this->assertSame('fail', $c['status']);
        $this->assertSame("Logstash logs no database reads. Subscribe it to each database's events, e.g. crm.*.", $c['detail']);

        $partial = self::good(['platform' => array_replace($p, ['logged_reads' => ['crm' => true, 'hr' => false, 'sports' => false]])]);
        $this->assertSame(
            'Logstash logs reads from 1 of 3 SQL services. Not logged: hr, sports. Subscribe Logstash to hr.*.',
            self::control($id, Checks::PLATFORM_AUDIT, $partial)['detail']
        );
        $this->assertSame('pass', self::control($id, Checks::PLATFORM_AUDIT, self::good())['status']);
    }

    /**
     * The root-admin control states what a missing super admin allows
     * (giving access and lowering the mode), and without df-compliance it fails instead of
     * dropping out of the score.
     */
    public function testRootAdminControl(): void
    {
        $p = self::good()->platform;
        $with = fn (array $changes) => self::good(['platform' => array_replace($p, $changes)]);

        $pass = self::control('hipaa', Checks::PLATFORM_ROOT_ADMIN, self::good());
        $this->assertSame('A super admin is designated: only they can give access to real values or lower the masking mode.', $pass['detail']);
        $none = self::control('hipaa', Checks::PLATFORM_ROOT_ADMIN, $with(['root_admin' => false]));
        $this->assertSame('fail', $none['status']);
        $this->assertStringContainsString('every admin can give access to real values and lower the masking mode', $none['detail']);
        $missing = self::control('iso27001', Checks::PLATFORM_ROOT_ADMIN, $with(['compliance_installed' => false, 'root_admin' => null]));
        $this->assertSame('fail', $missing['status']);
        $this->assertStringContainsString('Install df-compliance', $missing['detail']);
        $this->assertSame('none', $missing['fix']['kind']);
    }

    // ------------------------------------------------------------------------------------------
    // Unreadable state, thresholds and account checks
    // ------------------------------------------------------------------------------------------

    /**
     * UI-V1: server copy says "super admin" and "real values" like the rest of the UI (before:
     * "root admin" and "restricted data in clear").
     */
    #[DataProvider('baselineIds')]
    public function testServerCopySaysSuperAdminAndRealValues(string $id): void
    {
        $p = self::good()->platform;
        $open = [['role_id' => 3, 'name' => 'support', 'enabled' => true, 'scope' => 'all']];
        $states = [
            self::good(),
            self::fresh(),
            self::good(['roles' => $open]),
            self::good(['platform' => array_replace($p, ['root_admin' => false])]),
            self::good(['platform' => array_replace($p, ['compliance_installed' => false, 'root_admin' => null])]),
        ];
        $baseline = BaselineRegistry::get($id);
        foreach ($states as $i => $state) {
            foreach (Evaluator::controls($baseline, $state) as $c) {
                foreach (['title', 'detail'] as $field) {
                    $this->assertDoesNotMatchRegularExpression('/root admin|in (the )?clear/i', (string)$c[$field], "$id state $i {$c['id']} $field");
                }
            }
        }
        $byId = array_column($baseline['controls'], null, 'id');
        if (isset($byId[Checks::ACCESS_ROLES_RESTRICTED]) && $id !== 'pci_dss') {
            $this->assertSame('Roles never see restricted real values', $byId[Checks::ACCESS_ROLES_RESTRICTED]['title']);
        }
        if (isset($byId[Checks::ACCESS_ROLES_RESTRICTED])) {
            $this->assertSame('No role sees restricted real values.', self::control($id, Checks::ACCESS_ROLES_RESTRICTED, self::good())['detail']);
        }
        if (isset($byId[Checks::PLATFORM_ROOT_ADMIN])) {
            $this->assertSame(
                'No super admin: every admin can give access to real values and lower the masking mode. Run php artisan df:root_admin --admin_id=<id>.',
                self::control($id, Checks::PLATFORM_ROOT_ADMIN, $states[3])['detail']
            );
            $this->assertSame(
                'Every admin can give access to real values and lower the masking mode. Install df-compliance and designate a super admin (php artisan df:root_admin --admin_id=<id>).',
                self::control($id, Checks::PLATFORM_ROOT_ADMIN, $states[4])['detail']
            );
        }
    }

    /**
     * UI-V2: masking details name databases by label, as Data Masking does (before: "The last
     * scan couldn't read warehouse." on Compliance, "Couldn't read Warehouse." on Data Masking).
     */
    public function testMaskingDetailsNameDatabasesByLabel(): void
    {
        $state = self::good(['covered' => [
            ['id' => 1, 'name' => 'crm', 'label' => 'CRM', 'type' => 'pgsql', 'created_at' => null, 'last_scan_at' => self::NOW - 3600, 'scan_error' => null],
            ['id' => 2, 'name' => 'wh_prod_02', 'label' => 'Warehouse', 'type' => 'mysql', 'created_at' => null, 'last_scan_at' => null, 'scan_error' => 'Could not connect (SQLSTATE HY000)'],
            ['id' => 3, 'name' => 'legacy_db', 'label' => '', 'type' => 'sqlite', 'created_at' => null, 'last_scan_at' => null, 'scan_error' => null],
        ], 'uncovered' => [['id' => 9, 'name' => 'mongo_events', 'label' => 'Event store', 'type' => 'mongodb']]]);
        $this->assertSame(
            "The last scan couldn't read Warehouse. 1 of 3 SQL services not scanned in the last 30 days: legacy_db.",
            self::control('hipaa', Checks::MASKING_SCANNED, $state)['detail'],
            'a service without a label goes by its name'
        );
        $this->assertSame(
            'Masking is on, but 2 databases have never been scanned: Warehouse, legacy_db.',
            self::control('hipaa', Checks::MASKING_MODE, $state)['detail']
        );
        $handCheck = self::control('pci_dss', Checks::MASKING_SCANNED, self::good(['uncovered' => [['id' => 9, 'name' => 'mongo_events', 'label' => 'Event store', 'type' => 'mongodb']]]));
        $this->assertSame("The SQL service was scanned in the last 30 days. Data Masking can't scan Event store: check it by hand.", $handCheck['detail']);
    }

    /**
     * An unreadable scan history (State marks the services scan_unknown) is "Could not be
     * checked", never "never scanned" and never a pass; checks that do not depend on it are
     * unaffected, and Preview still reports Preview.
     */
    #[DataProvider('baselineIds')]
    public function testUnknownScanHistoryIsCouldNotBeChecked(string $id): void
    {
        $unknown = self::good(['covered' => [
            ['id' => 1, 'name' => 'crm', 'label' => 'CRM', 'type' => 'pgsql', 'created_at' => null, 'last_scan_at' => null, 'scan_error' => null, 'scan_unknown' => true],
        ]]);
        $byId = array_column(Evaluator::controls(BaselineRegistry::get($id), $unknown), null, 'id');
        foreach ([Checks::MASKING_MODE, Checks::MASKING_SCANNED, Checks::MASKING_REVIEW, Checks::MASKING_CLASSES] as $check) {
            if (!isset($byId[$check])) {
                continue;
            }
            $this->assertSame('fail', $byId[$check]['status'], "$id $check");
            $this->assertSame('Could not be checked: see the DreamFactory log.', $byId[$check]['detail'], "$id $check");
            $this->assertSame(['kind' => 'link', 'route' => '/api-security/data-masking'], $byId[$check]['fix'], "$id $check");
        }
        $this->assertSame('pass', $byId[Checks::ACCESS_AI]['status']);
        // A known problem still fails with its own detail and fix.
        if (isset($byId[Checks::MASKING_REVIEW])) {
            $waiting = self::control($id, Checks::MASKING_REVIEW, self::good(['covered' => $unknown->covered, 'verdicts' => ['masked' => 1, 'review' => 5, 'clear' => 0]]));
            $this->assertSame('5 columns wait for review (masked until decided).', $waiting['detail']);
            $this->assertSame(['kind' => 'link', 'route' => '/api-security/data-masking?filter=review'], $waiting['fix']);
        }
        $preview = self::control($id, Checks::MASKING_MODE, self::good(['mode' => 'preview', 'covered' => $unknown->covered]));
        $this->assertSame('New keys get real values: nothing is masked yet.', $preview['detail']);
        $this->assertSame('apply', $preview['fix']['kind']);
    }

    /** The score threshold is applied in State capture; the detail says which columns count. */
    public function testClassesDetailNamesTheThreshold(): void
    {
        $this->assertSame(
            'No column detected as protected data (score 70 or more) is marked not personal.',
            self::control('hipaa', Checks::MASKING_CLASSES, self::good())['detail']
        );
    }

    /** Admins who have not signed in for 90 days. */
    public function testInactiveAdmins(): void
    {
        $this->assertSame('pass', self::control('pci_dss', Checks::ACCESS_INACTIVE_ADMINS, self::good())['status']);
        $admins = [
            ['id' => 1, 'name' => 'Alex Admin', 'last_login_at' => self::NOW - 91 * 86400, 'created_at' => self::NOW - 400 * 86400],
            ['id' => 2, 'name' => 'Priya Shah', 'last_login_at' => null, 'created_at' => self::NOW - 120 * 86400],
            ['id' => 3, 'name' => 'Lee Chen', 'last_login_at' => self::NOW - 89 * 86400, 'created_at' => null],
        ];
        $c = self::control('pci_dss', Checks::ACCESS_INACTIVE_ADMINS, self::good(['admins' => $admins]));
        $this->assertSame('fail', $c['status']);
        $this->assertSame('2 admins have not signed in for 90 days: Alex Admin, Priya Shah. Deactivate the accounts or remove admin rights.', $c['detail']);
        $this->assertSame(['kind' => 'link', 'route' => '/admin-settings/admins'], $c['fix']);
        $this->assertSame('fail', self::control('soc2', Checks::ACCESS_INACTIVE_ADMINS, self::good(['admins' => null]))['status'], 'unknown');
    }

    /** Open registration. */
    public function testOpenRegistration(): void
    {
        $p = self::good()->platform;
        $this->assertSame('pass', self::control('hipaa', Checks::PLATFORM_OPEN_REGISTRATION, self::good())['status']);
        $c = self::control('hipaa', Checks::PLATFORM_OPEN_REGISTRATION, self::good(['platform' => array_replace($p, ['open_registration' => ['user']])]));
        $this->assertSame('fail', $c['status']);
        $this->assertSame('Open registration is on for user: anyone can create an account. Turn it off in the service settings.', $c['detail']);
    }

    /** Masking activity retention. */
    public function testLogRetention(): void
    {
        $p = self::good()->platform;
        $with = fn (int $days) => self::good(['platform' => array_replace($p, ['activity_retention_days' => $days])]);
        $this->assertSame('pass', self::control('pci_dss', Checks::PLATFORM_LOG_RETENTION, $with(400))['status']);
        $this->assertSame('Masking activity is kept forever.', self::control('cjis', Checks::PLATFORM_LOG_RETENTION, $with(0))['detail']);
        $short = self::control('pci_dss', Checks::PLATFORM_LOG_RETENTION, $with(90));
        $this->assertSame('fail', $short['status']);
        $this->assertSame('Masking activity is deleted after 90 days. Set DF_MASKING_ACTIVITY_RETENTION_DAYS to 365 or more (0 keeps it forever).', $short['detail']);
    }

    public function testHttpsPassSaysWhatIsNotChecked(): void
    {
        $this->assertSame(
            'APP_URL uses https (certificates and TLS versions are not checked).',
            self::control('pci_dss', Checks::PLATFORM_HTTPS, self::good())['detail']
        );
    }

    public function testAnOpenCheckSaysWhatIsWrong(): void
    {
        foreach (['hipaa', 'pci_dss', 'soc2', 'gdpr', 'cjis'] as $id) {
            foreach ([self::fresh(), self::good(['mode' => 'off'])] as $state) {
                foreach (Evaluator::controls(BaselineRegistry::get($id), $state) as $c) {
                    if ($c['status'] === 'fail') {
                        $this->assertNotEmpty($c['open_title'], $c['id']);
                        $this->assertNotSame($c['title'], $c['open_title']);
                    } else {
                        $this->assertArrayNotHasKey('open_title', $c);
                    }
                }
            }
        }
    }

    public function testAFormatOfOneColumnCounts(): void
    {
        $own = fn (string $class, string $format) => self::control('hipaa', Checks::MASKING_FORMAT, self::good(['columnFormats' => [['class' => $class, 'format' => $format, 'columns' => 2]]]));
        $this->assertSame('pass', $own('special_category', 'year')['status']);
        $this->assertSame('pass', $own('national_id', 'number')['status']);
        $this->assertSame('fail', $own('special_category', 'year_month')['status']);
        $this->assertStringContainsString('2 columns of', $own('special_category', 'year_month')['detail']);
    }

    public function testAdminsMaskedInEveryModeAreNamed(): void
    {
        $this->assertStringContainsString('only for admins', self::control('hipaa', Checks::MASKING_MODE, self::good(['mode' => 'off', 'adminsMasked' => true]))['detail']);
    }

    /** Masked one by one in another mode: titles speak of who gets real values, not of the mode. */
    public function testOpenTitlesWhenCallersAreMaskedOneByOne(): void
    {
        $title = fn (string $id, array $s) => self::control('hipaa', $id, self::good(['mode' => 'preview'] + $s))['open_title'] ?? 'passes';
        $this->assertSame('AI and MCP sessions get real values', $title(Checks::ACCESS_AI, []));
        $this->assertSame('AI and MCP sessions get real values', $title(Checks::ACCESS_AI, ['real' => ['key', 'agent']]));
        $this->assertSame('New AI and MCP sessions get real values', $title(Checks::ACCESS_AI, ['real' => ['key']]));
        $this->assertSame('Personal data is returned as real values', $title(Checks::MASKING_MODE, ['real' => ['admin']]));
        $this->assertSame('New keys get real values', $title(Checks::MASKING_MODE, ['real' => []]));
        $this->assertSame('passes', $title(Checks::ACCESS_ADMINS_ALL, ['adminsMasked' => true, 'adminsMode' => 'none']));
        $this->assertSame('Admins get real values without a grant', $title(Checks::ACCESS_ADMINS_ALL, []));
    }
}
