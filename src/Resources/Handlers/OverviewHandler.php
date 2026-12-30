<?php

namespace DreamFactory\Core\Masking\Resources\Handlers;

use DreamFactory\Core\Exceptions\BadRequestException;
use DreamFactory\Core\Exceptions\ConflictResourceException;
use DreamFactory\Core\Exceptions\NotFoundException;
use DreamFactory\Core\Exceptions\NotImplementedException;
use DreamFactory\Core\Exceptions\ServiceUnavailableException;
use DreamFactory\Core\Masking\Callers\FirstDefaults;
use DreamFactory\Core\Masking\Scanner\ScanRunner;
use DreamFactory\Core\Masking\Scanner\ScanVerdict;
use DreamFactory\Core\Masking\Support\Access;
use DreamFactory\Core\Masking\Baselines\RequestLog;
use DreamFactory\Core\Masking\Support\Activity;
use DreamFactory\Core\Masking\Support\Caller;
use DreamFactory\Core\Masking\Support\Catalog;
use DreamFactory\Core\Masking\Support\CallerColumns;
use DreamFactory\Core\Masking\Support\ColumnFormats;
use DreamFactory\Core\Masking\Support\ColumnGroups;
use DreamFactory\Core\Masking\Support\Coverage;
use DreamFactory\Core\Masking\Support\EffectiveValues;
use DreamFactory\Core\Masking\Support\RoleEnforcement;
use DreamFactory\Core\Masking\Support\RuleFeatures;
use DreamFactory\Core\Masking\Support\MadeUpData;
use DreamFactory\Core\Masking\Support\ScanHistory;
use DreamFactory\Core\Masking\Support\Settings;
use DreamFactory\Core\Masking\Support\Subject;
use DreamFactory\Core\Masking\Support\Tables;
use DreamFactory\Core\Masking\Support\Time;
use DreamFactory\Core\Masking\Support\Undo;
use Illuminate\Support\Facades\DB;

/**
 * GET/PATCH system/data_masking (overview, mode) and POST system/data_masking/scan.
 */
final class OverviewHandler
{
    public const SCAN_LAUNCHER = 'DreamFactory\\Core\\Masking\\Scanner\\ScanLauncher';

    public const SCAN_FIRST_MESSAGE = 'Scan your databases before turning masking on.';

    /** Most tables of one POST scan {service, tables}. */
    private const TABLES = 50;

    private const MODE_LABELS = ['off' => 'Off', 'on' => 'On'];

    public function overview(): array
    {
        // Settings are cached for up to an hour: never report a mode read from tables that are gone.
        Settings::revalidate();
        FirstDefaults::ensure();
        $scan = self::scanStatus();
        if ($scan['status'] === 'idle' && !Settings::has(Settings::FIRST_SCAN_AT) && self::anyScanFoundColumns()) {
            // The scanner normally records the first scan itself; this covers a scanner that
            // finished without doing so (idempotent). A scan that found no column is not a first
            // scan: it never switches the mode or allows On.
            Settings::afterScanCompleted();
        }

        $caller = Caller::current();
        $seesReal = false;
        $expires = null;
        if ($caller->isSysAdmin() && $caller->userId() !== null) {
            $seesReal = EffectiveValues::live()->sees(Subject::of($caller), null);
            if ($seesReal && Settings::adminsMode() === 'selected') {
                $grant = Access::activeGrant($caller->userId());
                $expires = $grant ? Time::iso($grant['expires_at']) : null;
            }
        }

        $wire = fn (array $s) => ['service' => $s['name'], 'label' => $s['label'], 'type' => $s['type']];

        return [
            'mode' => Settings::mode(),
            'features' => self::features(),
            'class_groups' => array_map(static fn (string $id, array $group): array => ['id' => $id] + $group, array_keys(Catalog::GROUPS), Catalog::GROUPS),
            'defaults' => FirstDefaults::question(),
            'scan' => $scan,
            'counts' => self::counts(),
            ...self::groups(),
            'you' => [
                'can_grant' => $caller->isSuperAdmin(),
                'sees_real_values' => $seesReal,
                'grant_expires_at' => $expires,
            ],
            'coverage' => [
                'covered' => array_map($wire, Coverage::covered()),
                'uncovered' => array_map($wire, Coverage::uncovered()),
            ],
        ];
    }

    /**
     * What this version can do beyond the first one, by name: `undecide` (PATCH column {id,
     * undecided: true}), `reason` (PATCH column {id, class: null, reason}), `check_codes` (code
     * and params on every check of system/security_baseline), `decide_many` (PATCH column {ids:
     * [...]}), `rule_preview` (GET system/security_baseline/{id}/rules), `role_enforce` and
     * `exception_origin` (enforce and set_by_turn_on of a role in access, PATCH mode with
     * remove_exceptions), `checked` (checked and unchecked_reason on every column),
     * `reason_needed` (on every column, and the check code no_reason), `rule_why` (why on the
     * rules of a baseline that match nothing), `baseline_chosen` (PATCH
     * system/security_baseline/{id} {chosen}), `report_reads` (reads in the evidence report),
     * `callers` (GET and PATCH callers), `column_formats` (format and linked with PATCH column, and
     * formats, linked and dates on a column), `stand_in_numbers` (the format number),
     * `mcp_masked_fields` (masked fields in the answers of MCP tools), `report_people` (people and
     * tests in the evidence report), `caller_columns` (columns, column and links with PATCH callers),
     * `callers_preview` (POST callers/preview), `caller_decides` (values: real of a column nobody has decided about is kept for
     * this caller, decided on every caller), `defaults_question` (defaults here and in GET
     * callers), `columns_by_caller` (gets on every column), `report_service` (service with the
     * evidence report), `report_not_known` (not_known by database in the reads of the report),
     * `reads_by_caller` (counted, by_caller and starts in the reads of the report; read_real,
     * read_masked, not_known, filter with the calls of callers/preview), `preview_scripts` (scripts with
     * POST callers/preview), `preview_also` (detail in also_changed there), `activity_undo` (POST
     * activity/{id}/undo, and undo=true with GET activity), `suggestions` (suggestions on every column),
     * `scan_tables` (tables with POST scan), `column_why` (why on every column), `report_incomplete` (incomplete in
     * the evidence report), `finding_readers` (GET system/security_baseline/{id}/readers), `rehearsal` (POST
     * and GET rehearsal), `column_json` (json_type and json in the formats of a column, the format year_iso),
     * `activity_actions` (grouped=true with GET activity, whole=true with POST activity/{id}/undo, and the query
     * parameter change_id), `column_alike` (alike on every column), `class_groups` (class_groups here, group on every
     * column), `rehearsal_can_read` (can_read with POST rehearsal), `format_chosen` (format_by and format_at on a column),
     * `column_groups` (groups and groups_by_service here, stands on every column), `column_matches` (matches on every
     * column, and as_linked in alike), `callers_waiting` (waiting on every caller, waits on its columns), `callers_to_check` (to_check on every caller), `column_new_keys`
     * (new_keys_columns with GET and PATCH callers, new_keys in its column, new_keys in gets of a column),
     * `callers_tests` (last_test_at on every caller), `readers_change` (POST system/security_baseline/{id}/readers),
     * `reader_changes` (changes on every reader of the evidence report).
     *
     * @return list<string>
     */
    private static function features(): array
    {
        return array_merge(
            ['undecide', 'check_codes', 'decide_many', 'rule_preview'],
            ScanVerdict::stored() ? ['reason'] : [],
            RoleEnforcement::stored() ? ['role_enforce', 'exception_origin'] : [],
            ['checked', 'rule_why', 'baseline_chosen', 'report_reads'],
            ScanVerdict::stored() ? ['reason_needed'] : [],
            RoleEnforcement::storesCallers() ? ['callers'] : [],
            ColumnFormats::stored() ? ['column_formats', 'stand_in_numbers'] : [],
            ['mcp_masked_fields', 'report_people'],
            CallerColumns::stored() ? ['caller_columns', 'callers_preview', 'caller_decides'] : [],
            RoleEnforcement::storesCallers() ? ['defaults_question'] : [],
            ['columns_by_caller', 'report_service', 'report_not_known'],
            RequestLog::reads() !== null ? ['reads_by_caller'] : [],
            CallerColumns::stored() ? ['preview_scripts', 'preview_also'] : [],
            ['activity_undo', 'suggestions', 'scan_tables', 'column_why', 'report_incomplete', 'finding_readers', 'rehearsal', 'column_json', 'activity_actions', 'column_alike', 'class_groups', 'rehearsal_can_read', 'column_groups', 'column_matches', 'reader_changes'],
            RoleEnforcement::storesCallers() ? ['callers_waiting', 'callers_to_check', 'callers_tests', 'readers_change'] : [],
            CallerColumns::stored() ? ['column_new_keys'] : [],
            ColumnFormats::storesWho() ? ['format_chosen'] : [],
            CallerColumns::storesHeld() ? ['column_nothing'] : [],
            RuleFeatures::all()
        );
    }

    /**
     * Raising the mode is always allowed (On needs a completed scan first); lowering it from On
     * (to Preview or Off) loosens masking and needs the super admin. Preview <-> Off is not
     * loosening: neither changes what apps receive. With remove_exceptions, going back also ends
     * the real-value access roles were given while masking was turned on.
     *
     * @throws BadRequestException|ConflictResourceException|\DreamFactory\Core\Exceptions\ForbiddenException
     */
    public function setMode(array $payload): array
    {
        Guard::denyAi('Blocked an attempt to change the masking mode');
        $mode = $payload['mode'] ?? null;
        if (!is_string($mode) || !in_array($mode, Settings::MODES, true)) {
            throw new BadRequestException("Invalid mode. Use 'off', 'preview' or 'on'.");
        }
        $remove = $payload['remove_exceptions'] ?? false;
        $remove = filter_var($remove, FILTER_VALIDATE_BOOLEAN, FILTER_NULL_ON_FAILURE);
        if ($remove === null) {
            throw new BadRequestException('Invalid remove_exceptions flag; use true or false.');
        }
        if ($remove && $mode === 'on') {
            throw new BadRequestException("remove_exceptions goes with mode 'off' or 'preview'.");
        }
        // One at a time with the changes of who gets real values, which work from the mode.
        AccessHandler::locked(static function () use ($mode, $remove): array {
            $current = Settings::mode();
            if ($mode === 'on' && $current !== 'on' && !ScanHistory::firstScanDone()) {
                // Before a first scan nothing is classified: On would serve real values as masked.
                throw new ConflictResourceException(self::SCAN_FIRST_MESSAGE);
            }
            if (self::lowers($current, $mode)) {
                Guard::requireSuperAdmin('Blocked an attempt to lower the masking mode', null, Guard::LOWER_MODE_MESSAGE);
            }
            if ($remove) {
                (new AccessHandler())->endTurnOnExceptions();
            }
            if ($mode !== $current || !Settings::has(Settings::MODE)) {
                $changed = $mode !== Settings::mode();
                $undo = $changed ? Undo::before([], true) : null;
                Settings::set(Settings::MODE, $mode);
                if ($changed) {
                    Activity::log('mode', $mode === 'preview' ? 'New keys get real values' : 'Masking set to ' . self::MODE_LABELS[$mode], null, $undo?->after()->meta() ?? []);
                }
            }

            return [];
        });

        return $this->overview();
    }

    /** True when going from $from to $to lowers masking (On to Preview or Off). */
    public static function lowers(string $from, string $to): bool
    {
        return $from === 'on' && $to !== 'on';
    }

    /**
     * @throws BadRequestException|NotFoundException|NotImplementedException
     */
    public function startScan(array $payload): array
    {
        Guard::denyAi('Blocked an attempt to start a scan');

        $service = $payload['service'] ?? null;
        if ($service !== null) {
            if (!is_string($service) || trim($service) === '') {
                throw new BadRequestException('Invalid service.');
            }
            $info = Coverage::byName(trim($service));
            if ($info === null || !$info['covered']) {
                throw new NotFoundException("'" . trim($service) . "' is not a database service Data Masking covers.");
            }
            if (!$info['is_active']) {
                throw new BadRequestException("Service '{$info['name']}' is not active.");
            }
            if (($payload['made_up'] ?? null) === true && Caller::current()->isSysAdmin()) {
                MadeUpData::mark((int)$info['id'], (string)$info['name'], (string)$info['type']);
            }
            $service = $info['name'];
            $serviceLabel = trim((string)($info['label'] ?? '')) !== '' ? trim((string)$info['label']) : $info['name'];
        }
        if (array_key_exists('tables', $payload)) {
            if ($service === null) {
                throw new BadRequestException('Send the service the tables are in.');
            }

            return $this->scanTables($info, $serviceLabel, $payload['tables']);
        }
        $sample = $payload['sample'] ?? null;
        if ($sample !== null && !is_bool($sample)) {
            $sample = filter_var($sample, FILTER_VALIDATE_BOOLEAN, FILTER_NULL_ON_FAILURE);
            if ($sample === null) {
                throw new BadRequestException('Invalid sample flag; use true or false.');
            }
        }

        if (self::scanStatus()['status'] === 'running') {
            return $this->overview(); // idempotent
        }
        if (!class_exists(self::SCAN_LAUNCHER)) {
            throw new NotImplementedException('Scanning is not available in this build of df-masking.');
        }
        if (Coverage::covered(true) === []) {
            throw new BadRequestException('There are no active database services to scan. Add a SQL database service first.');
        }

        $scanId = call_user_func([self::SCAN_LAUNCHER, 'start'], $service, Caller::current()->label(), $sample === true);
        Activity::log(
            'scan',
            $service === null ? 'Scan started' : 'Scan started for ' . ($serviceLabel ?? $service),
            $service,
            ['scan_id' => is_numeric($scanId) ? (int)$scanId : null, 'sample' => $sample === true]
        );

        return $this->overview();
    }

    /**
     * POST scan {service, tables: [...]}: looks at single tables and answers with their columns, as GET
     * column has them. `complete`: every table was looked at; otherwise `tables` says which were not
     * (left: ask again; failed: could not be read).
     *
     * @throws BadRequestException|NotFoundException|ServiceUnavailableException
     */
    private function scanTables(array $info, string $label, mixed $tables): array
    {
        if (!is_array($tables) || !array_is_list($tables) || $tables === [] || array_filter($tables, static fn ($t) => !is_string($t) || trim($t) === '') !== []) {
            throw new BadRequestException('tables must be a list of table names.');
        }
        $tables = array_values(array_unique($tables));
        if (count($tables) > self::TABLES) {
            throw new BadRequestException('Send up to ' . self::TABLES . ' tables at once.');
        }
        try {
            $found = (new ScanRunner())->scanTables($info, $tables);
        } catch (\Throwable $e) {
            throw new ServiceUnavailableException("'$label' could not be scanned: " . ScanHistory::reason($e) . '.');
        }
        $scanned = array_keys($found, 'scanned', true);
        if ($scanned !== []) {
            Activity::log('scan', 'Scanned ' . (count($scanned) === 1 ? "the table '{$scanned[0]}'" : count($scanned) . ' tables') . " of $label", $info['name'], ['tables' => array_map('strval', $scanned)]);
        }
        $missing = array_keys($found, 'missing', true);
        if ($missing !== []) {
            throw new NotFoundException("'$label' has no table '{$missing[0]}'.");
        }
        $columns = new ColumnHandler();

        return [
            'service' => $info['name'],
            'complete' => array_diff($found, ['scanned', 'known']) === [],
            'tables' => array_map(static fn ($table, string $status): array => ['table' => (string)$table, 'status' => $status], array_keys($found), $found),
            'resource' => array_merge(...array_map(static fn ($table): array => $columns->columns($info['name'], (string)$table)['resource'], array_keys($found))),
        ];
    }

    /**
     * finished_at: the latest successful scan; last_status: how the latest finished scan ended
     * ('done', 'partial' = some services could not be read, 'failed', null = never);
     * failed: the services it could not read, with a value-free reason; unknown: true when the
     * scan history could not be read (the other fields then say nothing about past scans, the
     * admin UI shows "Could not read the scan history" instead of the never-scanned state).
     *
     * @return array{status:string,progress:int|null,finished_at:string|null,columns:int,last_status:?string,
     *               failed:list<array{service_id:int,service:string,label:string,reason:string}>,unknown:bool}
     */
    public static function scanStatus(): array
    {
        if (class_exists(self::SCAN_LAUNCHER)) {
            try {
                $s = (array)call_user_func([self::SCAN_LAUNCHER, 'status']);
                $outcome = array_key_exists('last_status', $s) ? $s : ScanHistory::lastOutcome();

                return [
                    'status' => ($s['status'] ?? 'idle') === 'running' ? 'running' : 'idle',
                    'progress' => isset($s['progress']) ? max(0, min(100, (int)$s['progress'])) : null,
                    'finished_at' => isset($s['finished_at']) ? Time::iso($s['finished_at']) : null,
                    'columns' => (int)($s['columns'] ?? self::columnCount()),
                    'last_status' => $outcome['last_status'] ?? null,
                    'failed' => array_values((array)($outcome['failed'] ?? [])),
                    'unknown' => !empty($s['unknown']) || !empty($outcome['unknown']),
                ];
            } catch (\Throwable $e) {
                // fall through to the table-based status
            }
        }

        $running = null;
        $finished = null;
        $unknown = false;
        try {
            $staleMinutes = max(1, (int)config('df-masking.scan.stale_minutes', 5));
            $running = DB::table(Tables::SCAN)
                ->where('status', 'running')
                ->where('updated_at', '>=', now()->subMinutes($staleMinutes))
                ->orderByDesc('id')
                ->first(['progress']);
            $finished = DB::table(Tables::SCAN)->where('status', 'done')->max('finished_at');
        } catch (\Throwable $e) {
            $unknown = true;
        }
        $outcome = ScanHistory::lastOutcome();

        return [
            'status' => $running ? 'running' : 'idle',
            'progress' => $running ? max(0, min(100, (int)$running->progress)) : null,
            'finished_at' => Time::iso($finished),
            'columns' => self::columnCount(),
            'last_status' => $outcome['last_status'],
            'failed' => $outcome['failed'],
            'unknown' => $unknown || $outcome['unknown'],
        ];
    }

    /** @return array{masked:int,review:int,clear:int} for columns of existing covered services */
    public static function counts(): array
    {
        $out = ['masked' => 0, 'review' => 0, 'clear' => 0];
        $ids = Coverage::coveredIds();
        if ($ids === []) {
            return $out;
        }
        try {
            $rows = DB::table(Tables::COLUMN)
                ->whereIn('service_id', $ids)
                ->groupBy('verdict')
                ->select('verdict', DB::raw('COUNT(*) AS n'))
                ->get();
            foreach ($rows as $row) {
                if (isset($out[$row->verdict])) {
                    $out[$row->verdict] = (int)$row->n;
                }
            }
        } catch (\Throwable $e) {
        }

        return $out;
    }

    /**
     * The columns counted as the list of columns groups them (`stands`), all together and by service. Null when they
     * could not be read.
     *
     * @return array{groups:?array{personal:int,decide:int,not_personal:int,nothing_found:int},groups_by_service:?list<array>}
     */
    private static function groups(): array
    {
        try {
            $services = Coverage::covered();
            $counts = ColumnGroups::counts(array_column($services, 'id'));
        } catch (\Throwable $e) {
            return ['groups' => null, 'groups_by_service' => null];
        }
        $sum = array_fill_keys(ColumnGroups::ALL, 0);
        foreach ($counts as $one) {
            foreach ($one as $group => $n) {
                $sum[$group] += $n;
            }
        }

        return [
            'groups' => $sum,
            'groups_by_service' => array_map(static fn (array $s): array => ['service' => $s['name']] + $counts[$s['id']], $services),
        ];
    }

    private static function columnCount(): int
    {
        $ids = Coverage::coveredIds();
        if ($ids === []) {
            return 0;
        }
        try {
            return (int)DB::table(Tables::COLUMN)->whereIn('service_id', $ids)->count();
        } catch (\Throwable $e) {
            return 0;
        }
    }

    /** A scan completed and found at least one column (a scan of empty databases is not a first scan). */
    private static function anyScanFoundColumns(): bool
    {
        try {
            return DB::table(Tables::SCAN)->where('status', 'done')->where('columns_done', '>', 0)->exists();
        } catch (\Throwable $e) {
            return false;
        }
    }
}
