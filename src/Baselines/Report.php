<?php

namespace DreamFactory\Core\Masking\Baselines;

use DreamFactory\Core\Masking\Scanner\ScanVerdict;
use DreamFactory\Core\Masking\Support\Catalog;
use DreamFactory\Core\Masking\Support\ColumnGroups;
use DreamFactory\Core\Masking\Support\MadeUpData;
use DreamFactory\Core\Masking\Support\ReasonNeeded;
use DreamFactory\Core\Masking\Support\Sentences;
use DreamFactory\Core\Masking\Support\Tables;
use DreamFactory\Core\Masking\Support\TakenBack;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;

/**
 * Evidence report for one baseline: instance facts, the evaluated controls, the masking
 * inventory (counts only), who can see real values, how often they were read (ReadRecord), and
 * the masking activity of the last 90 days. Contains no data values: only settings, counts, names of services, roles, classes and
 * admins, activity sentences (which never carry values by contract), and the reasons people gave
 * for a decision, in their own words.
 *
 * The controls are those of BaselineService::detail(), so a check has the same status in the
 * report as on the page. The masking and access parts list settings; `in_force` says whether they
 * have an effect (masking On) or are only prepared (Off, Preview).
 */
final class Report
{
    public const ACTIVITY_DAYS = 90;

    /** Activity entries included in full; counts per kind always cover the whole window. */
    public const ACTIVITY_MAX_ENTRIES = 5000;

    public const DISCLAIMER = 'A baseline checks the DreamFactory settings that support these framework requirements. '
        . 'It is not a certification and does not cover controls outside DreamFactory.';

    /** frameworks and disclaimer repeat on every row, so each row stands on its own when filtered. */
    private const CSV_HEADER = [
        'baseline_id', 'baseline', 'control_id', 'title', 'status', 'detail', 'references', 'generated_at',
        'frameworks', 'disclaimer',
    ];

    private function __construct()
    {
    }

    /**
     * @param array $detail BaselineService::detail() output for the same snapshot
     * @param array{id:int,name:string,label:?string}|null $service only this database: its inventory, readers, reads and
     *        activity. The controls and the settings are those of the instance.
     */
    public static function build(array $baseline, State $state, array $detail, ?array $service = null): array
    {
        $report = [
            'report' => 'DreamFactory Compliance baseline evidence',
            'generated_at' => Time::iso($state->now),
            'disclaimer' => self::DISCLAIMER,
            'scope' => $service === null ? null : ['service' => $service['name'], 'label' => trim((string)($service['label'] ?? '')) ?: $service['name']],
            'services' => $detail['services'],
            'suggested_service' => $detail['suggested_service'],
            'instance' => self::instance(),
            'baseline' => [
                'id' => $baseline['id'],
                'name' => $baseline['name'],
                'vertical' => $baseline['vertical'],
                'frameworks' => $baseline['frameworks'],
                'adopted' => $detail['adopted'],
                'adopted_at' => $detail['adopted_at'],
                'adopted_by' => $detail['adopted_by'],
                'applied_at' => $detail['applied_at'],
            ],
            'score' => $detail['score'],
            'controls' => array_map(fn (array $c) => [
                'id' => $c['id'],
                'title' => $c['title'],
                'refs' => $c['refs'],
                'status' => $c['status'],
                'detail' => $c['detail'],
                'code' => $c['code'],
            ] + (isset($c['params']) ? ['params' => $c['params']] : []) + (isset($c['open_title']) ? ['open_title' => $c['open_title']] : []), $detail['controls']),
            'pending_changes' => $detail['changes'],
            'masking' => [
                'mode' => $state->mode,
                'in_force' => $state->mode === 'on',
                'ai' => $state->ai,
                'formats' => self::formats($state),
                'column_formats' => $state->columnFormats ?? [],
                'inventory' => self::inventory($state, $service['id'] ?? null),
                'marked_not_sensitive' => self::markedNotSensitive($service['id'] ?? null),
            ],
            'access' => self::access($state, $service['name'] ?? null),
            'reads' => ReadRecord::capture($state->now, $service['name'] ?? null),
            'activity' => self::activity($state, $service['name'] ?? null),
        ];

        return $report + ['incomplete' => self::incomplete($report, $state)];
    }

    /**
     * The parts that could not be read this time, by name: settings, inventory, databases, scan_history, decisions,
     * readers, reads, activity. Empty: the report is complete. What an instance does not record (it has no
     * request log) is not missing.
     *
     * @return list<string>
     */
    private static function incomplete(array $report, State $state): array
    {
        return array_keys(array_filter([
            'settings' => $state->errors !== [],
            'inventory' => isset($report['masking']['inventory']['error']),
            'databases' => $report['services'] === null,
            'scan_history' => isset($report['masking']['inventory']['scan_history_error']),
            'decisions' => isset($report['masking']['marked_not_sensitive']['error']),
            'readers' => isset($report['access']['readers_error']),
            'reads' => $report['reads']['not_known_reason'] === ReadRecord::UNREADABLE,
            'activity' => isset($report['activity']['error']),
        ]));
    }

    /**
     * One row per control, RFC 4180, with a header row. Every row carries the frameworks the
     * baseline maps to and the disclaimer (a baseline is not a certification).
     */
    public static function csv(array $report): string
    {
        $frameworks = implode('; ', (array)($report['baseline']['frameworks'] ?? []));
        $disclaimer = (string)($report['disclaimer'] ?? self::DISCLAIMER);
        $out = fopen('php://temp', 'r+');
        fputcsv($out, self::CSV_HEADER, ',', '"', '');
        foreach ($report['controls'] as $control) {
            fputcsv($out, array_map([self::class, 'cell'], [
                $report['baseline']['id'],
                $report['baseline']['name'],
                $control['id'],
                $control['title'],
                $control['status'],
                (string)($control['detail'] ?? ''),
                implode('; ', $control['refs']),
                $report['generated_at'],
                $frameworks,
                $disclaimer,
            ]), ',', '"', '');
        }
        rewind($out);
        $csv = stream_get_contents($out);
        fclose($out);

        return (string)$csv;
    }

    public static function filename(string $baselineId, int $now, string $extension, ?string $service = null): string
    {
        return sprintf('dreamfactory-%s-baseline-%s%s.%s', $baselineId, $service === null ? '' : preg_replace('/[^A-Za-z0-9_-]+/', '-', $service) . '-', gmdate('Y-m-d', $now), $extension);
    }

    /** Keeps a CSV cell from being read as a spreadsheet formula. */
    private static function cell(string $value): string
    {
        return ($value !== '' && in_array($value[0], ['=', '+', '-', '@', "\t", "\r"], true)) ? "'" . $value : $value;
    }

    // ------------------------------------------------------------------------------------------

    private static function instance(): array
    {
        $info = [
            'url' => self::safe(fn () => config('app.url')),
            'version' => self::safe(fn () => config('app.version')),
            'license' => self::safe(fn () => \DreamFactory\Core\Utility\Environment::getLicenseLevel()),
            'install_type' => self::safe(fn () => env('DF_INSTALL')),
            'host' => self::safe(fn () => php_uname('n')),
            'system_db_driver' => self::safe(fn () => config('database.default')),
            'php' => PHP_VERSION,
            'df_masking' => self::safe(function () {
                $version = class_exists(\Composer\InstalledVersions::class)
                    && \Composer\InstalledVersions::isInstalled('dreamfactory/df-masking')
                    ? \Composer\InstalledVersions::getPrettyVersion('dreamfactory/df-masking')
                    : null;
                $provider = 'DreamFactory\\Core\\Masking\\ServiceProvider';
                if ((!is_string($version) || $version === '' || str_starts_with($version, 'dev-'))
                    && defined($provider . '::VERSION')) {
                    $version = constant($provider . '::VERSION');
                }

                return $version;
            }),
        ];

        return array_map(fn ($v) => is_scalar($v) ? $v : null, $info);
    }

    /** @return list<array{class:string,label:string,tier:string,format:string}> */
    private static function formats(State $state): array
    {
        $out = [];
        foreach (Catalog::classes() as $class) {
            $format = $state->formatOf($class['id']);
            $out[] = [
                'class' => $class['id'],
                'label' => Catalog::label($class['id']),
                'tier' => $class['tier'],
                'format' => $format,
            ];
        }

        return $out;
    }

    private static function inventory(State $state, ?int $only): array
    {
        $covered = array_filter($state->covered ?? [], static fn (array $svc) => $only === null || $svc['id'] === $only);
        $totals = ['masked' => 0, 'review' => 0, 'clear' => 0, 'columns' => 0];
        $services = [];
        $classes = [];
        $tiers = [];
        $decisions = ['kept_masked' => 0, 'marked_not_sensitive' => 0, 'sample_data' => 0];

        try {
            $rows = DB::table(Tables::COLUMN . ' as c')
                ->join('service as s', 's.id', '=', 'c.service_id')
                ->when($only !== null, static fn ($q) => $q->where('c.service_id', $only))
                ->groupBy('c.service_id', 's.name', 's.label', 's.type', 'c.verdict', 'c.class', 'c.tier', 'c.source', 'c.decided_by', 'c.decided_by_id')
                ->orderBy('s.name')
                ->get([
                    'c.service_id', 's.name', 's.label', 's.type', 'c.verdict', 'c.class', 'c.tier', 'c.source',
                    'c.decided_by', 'c.decided_by_id',
                    DB::raw('COUNT(*) as n'),
                ]);
        } catch (\Throwable $e) {
            self::warn('inventory', $e);

            return ['error' => 'The masking inventory could not be read.'];
        }

        $lastScan = [];
        $scanError = [];
        $empty = [];
        foreach ($covered as $svc) {
            $lastScan[$svc['id']] = $svc['last_scan_at'];
            $scanError[$svc['id']] = $svc['scan_error'] ?? null;
            $empty[$svc['id']] = !empty($svc['empty']);
        }

        foreach ($rows as $row) {
            $n = (int)$row->n;
            $verdict = (string)$row->verdict;
            if (!isset($totals[$verdict])) {
                continue;
            }
            $sid = (int)$row->service_id;
            $services[$sid] ??= [
                'service' => (string)$row->name,
                'label' => is_string($row->label) && $row->label !== '' ? $row->label : (string)$row->name,
                'type' => (string)$row->type,
                'masked' => 0,
                'review' => 0,
                'clear' => 0,
                'last_scanned_at' => Time::iso($lastScan[$sid] ?? null),
                'scan_error' => $scanError[$sid] ?? null,
                'empty' => $empty[$sid] ?? false,
            ];
            $services[$sid][$verdict] += $n;
            $totals[$verdict] += $n;
            $totals['columns'] += $n;

            if ($row->source === 'admin') {
                $decisions[MadeUpData::decided($row) ? 'sample_data' : ($verdict === 'clear' ? 'marked_not_sensitive' : 'kept_masked')] += $n;
            }
            if ($verdict === 'clear' || !is_string($row->class) || $row->class === '') {
                continue;
            }
            $class = $row->class;
            $classes[$class] ??= [
                'class' => $class,
                'label' => Catalog::label($class),
                'tier' => Catalog::tierOf($class) ?? (string)$row->tier,
                'masked' => 0,
                'review' => 0,
            ];
            $classes[$class][$verdict] += $n;
            $tier = $classes[$class]['tier'];
            $tiers[$tier] ??= ['tier' => $tier, 'label' => Catalog::tierLabel($tier), 'masked' => 0, 'review' => 0];
            $tiers[$tier][$verdict] += $n;
        }

        // Covered services never scanned still belong in the inventory (empty: no tables to scan).
        foreach ($covered as $svc) {
            $services[$svc['id']] ??= [
                'service' => $svc['name'],
                'label' => $svc['label'],
                'type' => $svc['type'],
                'masked' => 0,
                'review' => 0,
                'clear' => 0,
                'last_scanned_at' => Time::iso($svc['last_scan_at']),
                'scan_error' => $svc['scan_error'] ?? null,
                'empty' => !empty($svc['empty']),
            ];
        }

        // Catalog order for classes and tiers; services by name.
        $classOrder = array_flip(Catalog::ids());
        uksort($classes, fn ($a, $b) => ($classOrder[$a] ?? 999) <=> ($classOrder[$b] ?? 999));
        $tierOrder = array_flip(Catalog::tiers());
        uksort($tiers, fn ($a, $b) => ($tierOrder[$a] ?? 999) <=> ($tierOrder[$b] ?? 999));
        $services = array_values($services);
        usort($services, fn ($a, $b) => strcmp($a['service'], $b['service']));

        // The same columns by where they stand, as the list of columns groups them (ColumnGroups); null when unknown.
        $groups = self::groups(array_column($covered, 'id', 'name'));
        $services = array_map(static fn (array $s): array => $s + ['groups' => $groups['services'][$s['service']] ?? null], $services);

        $inventory = [
            'totals' => $totals,
            'groups' => $groups['all'],
            'admin_decisions' => $decisions,
            'services' => $services,
            'classes' => array_values($classes),
            'tiers' => array_values($tiers),
        ];
        // last_scanned_at null then means "unknown", not "never scanned".
        if (array_filter($covered, fn ($svc) => !empty($svc['scan_unknown'])) !== []) {
            $inventory['scan_history_error'] = 'The scan history could not be read.';
        }

        return $inventory;
    }

    /**
     * @param array<string,int> $services name => id
     * @return array{all:?array<string,int>,services:array<string,array<string,int>>}
     */
    private static function groups(array $services): array
    {
        try {
            $counts = ColumnGroups::counts(array_values($services));
        } catch (\Throwable $e) {
            self::warn('groups of columns', $e);

            return ['all' => null, 'services' => []];
        }
        $all = [];
        foreach (ColumnGroups::ALL as $group) {
            $all[$group] = array_sum(array_column($counts, $group));
        }

        return ['all' => $all, 'services' => array_map(static fn (int $id): array => $counts[$id], $services)];
    }

    /**
     * The columns a person marked not personal, with who, when and why (null where nobody gave a
     * reason, reason_needed where one is needed). They are not masked on that person's word, so the
     * report names each one. Those that came decided with made-up records are no person's word: `sample_data` counts them.
     *
     * @return array{total:int,sample_data:int,entries:list<array>,truncated:bool,error?:string}
     */
    private static function markedNotSensitive(?int $only): array
    {
        $result = ['total' => 0, 'sample_data' => 0, 'entries' => [], 'truncated' => false];
        try {
            $query = DB::table(Tables::COLUMN . ' as c')
                ->join('service as s', 's.id', '=', 'c.service_id')
                ->when($only !== null, static fn ($q) => $q->where('c.service_id', $only))
                ->where('c.source', 'admin')
                ->where('c.verdict', 'clear');
            $made = static fn ($q) => $q->whereIn('c.service_id', MadeUpData::ids())->where('c.decided_by', MadeUpData::BY)->whereNull('c.decided_by_id');
            $result['sample_data'] = (clone $query)->where($made)->count();
            $query->whereNot($made);
            $result['total'] = (clone $query)->count();
            $fields = ['s.name', 'c.table_name', 'c.column_name', 'c.detected_class', 'c.decided_by', 'c.decided_at'];
            $rows = $query->orderBy('s.name')->orderBy('c.table_name')->orderBy('c.column_name')
                ->limit(self::ACTIVITY_MAX_ENTRIES)
                ->get(array_merge($fields, array_map(static fn (string $f) => 'c.' . $f, array_merge(
                    ReasonNeeded::FIELDS,
                    ScanVerdict::stored() ? [ScanVerdict::REASON, ScanVerdict::COLUMN] : []
                ))));
            $health = ReasonNeeded::healthTables();
            foreach ($rows as $row) {
                $result['entries'][] = [
                    'column' => $row->name . '.' . $row->table_name . '.' . $row->column_name,
                    'detected_class' => $row->detected_class,
                    'decided_by' => $row->decided_by,
                    'decided_at' => Time::iso(Time::ts($row->decided_at)),
                    'reason' => $row->{ScanVerdict::REASON} ?? null,
                    'reason_needed' => ReasonNeeded::of($row, $health),
                ];
            }
            $result['truncated'] = $result['total'] > count($result['entries']);
        } catch (\Throwable $e) {
            self::warn('decisions', $e);
            $result['error'] = 'The decisions about columns could not be read.';
        }

        return $result;
    }

    private static function access(State $state, ?string $service): array
    {
        $grants = [];
        foreach ($state->grants ?? [] as $grant) {
            $grants[] = [
                'admin' => $grant['name'],
                'email' => $grant['email'],
                'expires_at' => Time::iso($grant['expires_at']),
            ];
        }
        $roles = [];
        foreach ($state->roles ?? [] as $role) {
            if ($role['enabled'] && empty($role['enforce'])) { // masked in every mode wins
                $roles[] = ['role' => $role['name'], 'scope' => $role['scope']];
            }
        }

        return [
            'in_force' => $state->mode === 'on',
            'admins_mode' => $state->adminsMode,
            'admin_grants' => $state->adminsMode === 'selected' ? $grants : [],
            'ai' => $state->ai,
            'roles_with_real_values' => $roles,
            'root_admin_designated' => $state->platformValue('root_admin'),
            'roles_masked_in_every_mode' => $state->enforcedRoles(),
            'admins_masked_in_every_mode' => $state->adminsMasked,
            'ai_as_admin_masked_in_every_mode' => $state->aiAdminsMasked || $state->adminsMasked && $state->ai === 'masked',
            // Single columns otherwise than a caller gets them in general: `exceptions` of the readers.
            'callers_with_real_columns' => array_values($state->realColumns),
        ] + self::readers($service);
    }

    /** Who can read sensitive columns, by the way they come in, and the people without a role. */
    private static function readers(?string $service): array
    {
        try {
            $readers = new Readers($service);

            return [
                'readers' => $readers->list(null, true),
                'keys' => $readers->keys(),
            ] + Readers::peopleWithoutRole(self::ACTIVITY_MAX_ENTRIES);
        } catch (\Throwable $e) {
            self::warn('readers', $e);

            return ['readers' => null, 'keys' => null, 'users_without_role' => null, 'users_without_role_total' => null, 'readers_error' => 'Who can read these columns could not be determined.'];
        }
    }

    private static function activity(State $state, ?string $service): array
    {
        // Of one database: what names it or something in it, and what counts for all of them.
        $of = static fn ($q) => $service === null ? $q : $q->where(static fn ($w) => $w
            ->where('target', $service)->orWhereRaw("target LIKE ? ESCAPE '!'", [strtr($service, ['!' => '!!', '%' => '!%', '_' => '!_']) . '.%'])
            ->orWhere(static fn ($g) => $g->whereNull('target')->whereIn('kind', ['mode', 'access'])));
        $since = $state->now - self::ACTIVITY_DAYS * 86400;
        $sinceAt = Time::carbon($since);
        $result = [
            'since' => Time::iso($since),
            'total' => 0,
            'by_kind' => [],
            'entries' => [],
            'tried' => 0,
            'truncated' => false,
        ];

        try {
            $byKind = $of(DB::table(Tables::ACTIVITY))
                ->where('created_at', '>=', $sinceAt)
                ->groupBy('kind')
                ->orderBy('kind')
                ->get(['kind', DB::raw('COUNT(*) as n')]);
            foreach ($byKind as $row) {
                $result['by_kind'][] = ['kind' => (string)$row->kind, 'count' => (int)$row->n];
                $result['total'] += (int)$row->n;
            }

            $rows = $of(DB::table(Tables::ACTIVITY))
                ->where('created_at', '>=', $sinceAt)
                ->orderBy('created_at', 'desc')
                ->orderBy('id', 'desc')
                ->limit(self::ACTIVITY_MAX_ENTRIES)
                ->get(['id', 'created_at', 'actor', 'kind', 'text', 'target']);
            $back = TakenBack::since($since);
            foreach ($rows as $row) {
                $undone = $back['undone'][(int)$row->id] ?? null;
                $undoes = $back['undoes'][(int)$row->id] ?? null;
                $result['entries'][] = [
                    'id' => (int)$row->id,
                    'at' => Time::iso(Time::ts($row->created_at)),
                    'actor' => (string)$row->actor,
                    'kind' => (string)$row->kind,
                    'text' => Sentences::said((string)$row->text),
                    'target' => $row->target !== null ? (string)$row->target : null,
                    'undone' => $undone,
                    'undoes' => $undoes['id'] ?? null,
                    'tried' => ($undone['tried'] ?? false) || ($undoes['tried'] ?? false),
                ];
            }
            $result['tried'] = count(array_filter($result['entries'], static fn (array $e): bool => $e['undone']['tried'] ?? false));
            $result['truncated'] = $result['total'] > count($result['entries']);
        } catch (\Throwable $e) {
            self::warn('activity', $e);
            $result['error'] = 'The masking activity could not be read.';
        }

        return $result;
    }

    private static function safe(callable $fn): mixed
    {
        try {
            return $fn();
        } catch (\Throwable $e) {
            return null;
        }
    }

    private static function warn(string $part, \Throwable $e): void
    {
        try {
            Log::warning('df-masking baselines: evidence report could not read ' . $part . ': ' . $e->getMessage());
        } catch (\Throwable $ignored) {
        }
    }
}
