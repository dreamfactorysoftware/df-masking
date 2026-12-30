<?php

namespace DreamFactory\Core\Masking\Baselines;

use DreamFactory\Core\Masking\Support\Catalog;
use DreamFactory\Core\Masking\Support\ColumnFormats;
use DreamFactory\Core\Masking\Support\EffectiveValues;
use DreamFactory\Core\Masking\Support\Subject;
use Illuminate\Support\Facades\Log;

/**
 * Evaluates a baseline's controls against a State snapshot. Pure: no database access, so the
 * same snapshot can score all seven baselines in one request.
 *
 * Every control yields {id, title, refs, status, detail, code, params?, fix}:
 *   status 'pass' | 'fail' | 'manual' (checked by people, outside DreamFactory) | 'na'
 *   open_title while failing: the title said the other way round, what is wrong
 *   detail one short sentence, never a data value (counts, class labels, service/role names)
 *   code   a short id of that sentence that stays the same when its wording changes, unique
 *          within the check: 'ok', 'nothing_to_check', 'unknown', 'waits_for_masking', or what is
 *          open ('too_long'). Null for manual items
 *   params the numbers and times of the sentence, by name; left out when it has none
 *   fix    {kind: 'apply'|'link'|'none', route} while failing; {kind:'none', route:null} otherwise
 *
 * A check passes only when its title is true:
 *   - "... is masked in API responses" passes only when no active key, agent or person gets personal columns as
 *     they are stored without a reason on record (RealReaders), whatever new keys get. With a reason for
 *     each it passes and says how many there are. The checks whose title leaves no room for one ("never",
 *     AI and MCP sessions) stay open with a reason too, and count the same callers.
 *   - A check about what callers get to see (Checks::prepared()) passes only with masking On. In
 *     Off and Preview it fails, says what is prepared, and its fix leads to the masking mode.
 *   - The masking checks never pass on an instance where nothing has been scanned yet (nothing
 *     is classified, so nothing is masked), and a database a scan could not read does not count
 *     as scanned.
 *   - A database without tables (State marks it empty) is nothing to scan: it is not counted,
 *     and with no other database the checks about scanned columns are 'na'.
 *   - When the scan history itself cannot be read (State marks those services scan_unknown), the
 *     checks that depend on it say "Could not be checked" instead of "never scanned".
 *
 * Details name services by their label, as the rest of the admin UI does.
 */
final class Evaluator
{
    /** The setting of the server for how many days DreamFactory's request log keeps a call. */
    public const LOG_SETTING = 'DF_AGENTS_LEDGER_RETENTION_DAYS';

    private const MODE_RANK = ['off' => 0, 'preview' => 1, 'on' => 2];

    /** Grants are compared with a minute of slack so a cap applied a moment ago never fails. */
    private const GRANT_SLACK_SECONDS = 60;

    /** What a check without a code of its own answers. */
    private const CODES = ['pass' => 'ok', 'na' => 'nothing_to_check', 'manual' => 'by_hand', 'fail' => 'open'];

    private const UNKNOWN = 'Could not be checked: see the DreamFactory log.';

    private function __construct()
    {
    }

    /**
     * @return list<array{id:string,title:string,refs:string[],status:string,detail:?string,code:?string,params?:array<string,int|string|null>,fix:array{kind:string,route:?string}}>
     */
    public static function controls(array $baseline, State $state): array
    {
        $out = [];
        foreach ($baseline['controls'] as $control) {
            $out[] = self::control($control, $baseline, $state);
        }

        return $out;
    }

    /** @return array{pass:int,fail:int,manual:int,total:int} total excludes 'na' */
    public static function score(array $controls): array
    {
        $score = ['pass' => 0, 'fail' => 0, 'manual' => 0, 'total' => 0];
        foreach ($controls as $control) {
            if (isset($score[$control['status']])) {
                $score[$control['status']]++;
                $score['total']++;
            }
        }

        return $score;
    }

    public static function control(array $control, array $baseline, State $state): array
    {
        $id = $control['id'];
        $result = [
            'id' => $id,
            'title' => $control['title'],
            'refs' => array_values($control['refs']),
            'status' => 'manual',
            'detail' => $control['detail'] ?? null,
            'code' => null,
            'fix' => ['kind' => 'none', 'route' => null],
        ];
        if (Checks::isManual($id)) {
            return $result;
        }

        try {
            $answer = self::evaluate($id, $control['params'] ?? [], $baseline, $state);
        } catch (\Throwable $e) {
            try {
                Log::warning('df-masking baselines: check ' . $id . ' failed: ' . $e->getMessage());
            } catch (\Throwable $ignored) {
            }
            $answer = self::unknown();
        }
        [$status, $detail] = $answer;

        // Masking applies to administrators in every mode: what is set for them is in force.
        $inForce = $state->mode === 'on' || ($state->adminsMasked && in_array($id, [Checks::ACCESS_ADMINS_ALL, Checks::ACCESS_GRANT_EXPIRY], true));
        $prepared = $status === 'pass' && !$inForce ? Checks::prepared($id) : null;
        if ($prepared !== null) {
            // The settings are right, but nobody gets masked values until masking is On.
            $result['status'] = 'fail';
            $result['detail'] = $prepared . ', but ' . lcfirst(self::modeSentence($state));
            $result['code'] = 'waits_for_masking';
            $result['fix'] = ['kind' => 'link', 'route' => Checks::ROUTE_DATA_MASKING];
            $result['open_title'] = self::openTitle($id, $result['code'], $state);

            return $result;
        }

        $result['status'] = $status;
        $result['detail'] = $detail;
        $result['code'] = $answer[2] ?? self::CODES[$status];
        if (!empty($answer[3])) {
            $result['params'] = $answer[3];
        }
        if ($status === 'fail') {
            $result['fix'] = self::fixFor($id, $control['params'] ?? [], $baseline, $state, $result['code']);
            $result['open_title'] = self::openTitle($id, $result['code'], $state);
        }

        return $result;
    }

    /** The title of an open check, by who gets real values now. */
    private static function openTitle(string $id, string $code, State $s): ?string
    {
        $ways = in_array($code, ['off', 'preview', 'waits_for_masking'], true) && $s->real !== null ? Checks::speaksOf($id) : null;

        return Checks::openTitle($id, $ways !== null && array_intersect($ways, $s->real) === [] ? 'nobody_yet' : $code);
    }

    /** @return array{0:string,1:?string,2?:string,3?:array<string,int|string|null>} [status, detail, code, params] */
    private static function evaluate(string $id, array $params, array $baseline, State $s): array
    {
        return match ($id) {
            Checks::MASKING_MODE => self::maskingMode($params, $s),
            Checks::MASKING_SCANNED => self::maskingScanned($params, $s),
            Checks::MASKING_REVIEW => self::maskingReview($s),
            Checks::MASKING_UNDECIDED => self::maskingUndecided($s),
            Checks::MASKING_CLASSES => self::maskingClasses($baseline, $s),
            Checks::MASKING_FORMAT => self::maskingFormat($baseline, $s),
            Checks::ACCESS_AI => self::accessAi($s),
            Checks::ACCESS_GRANT_EXPIRY => self::accessGrantExpiry($baseline, $s),
            Checks::ACCESS_ADMINS_ALL => self::accessAdminsAll($s),
            Checks::ACCESS_ROLES_RESTRICTED => self::accessRolesRestricted($s),
            Checks::ACCESS_INACTIVE_ADMINS => self::accessInactiveAdmins($params, $s),
            Checks::PLATFORM_HTTPS => self::platformHttps($s),
            Checks::PLATFORM_DEBUG => self::platformDebug($s),
            Checks::PLATFORM_SESSION_TTL => self::platformSessionTtl($params, $s),
            Checks::PLATFORM_CORS => self::platformCors($s),
            Checks::PLATFORM_RATE_LIMIT => self::platformRateLimit($s),
            Checks::PLATFORM_AUDIT => self::platformAudit($params, $s),
            Checks::PLATFORM_ROOT_ADMIN => self::platformRootAdmin($s),
            Checks::PLATFORM_OPEN_REGISTRATION => self::platformOpenRegistration($s),
            Checks::PLATFORM_LOG_RETENTION => self::platformLogRetention($params, $s),
            Checks::PLATFORM_REQUEST_LOG_RETENTION => self::requestLogRetention($params, $s),
            default => throw new \LogicException("Unknown check '$id'."),
        };
    }

    /** @return array{kind:string,route:?string} */
    private static function fixFor(string $id, array $params, array $baseline, State $s, string $code): array
    {
        $fix = Checks::fix($id);
        // Masking checks that fail only because databases were never scanned are fixed by a
        // scan, not by Apply or the review filters. When the scan history could not be read and
        // the check could not be decided, they go to Data Masking too (its scan status).
        $known = !self::historyUnknown($s);
        $scanFirst = match ($id) {
            Checks::MASKING_MODE => self::modeReached($params, $s) && (!$known || self::neverScanned($s) !== []),
            Checks::MASKING_REVIEW, Checks::MASKING_UNDECIDED, Checks::MASKING_CLASSES => $known ? self::nothingScanned($s) : $code === 'unknown',
            default => false,
        };
        if ($scanFirst) {
            return ['kind' => 'link', 'route' => Checks::ROUTE_DATA_MASKING];
        }
        if ($id === Checks::MASKING_UNDECIDED && $code === 'no_reason') {
            return ['kind' => 'link', 'route' => Checks::ROUTE_DATA_MASKING_CLEAR];
        }
        // How long the request log keeps a call is a setting of the server.
        if ($id === Checks::PLATFORM_AUDIT && $code === 'request_log_short') {
            return ['kind' => 'none', 'route' => null];
        }
        // Single columns are given back where they were given.
        if ($code === 'some_columns' || $code === 'real_without_reason') {
            return ['kind' => 'link', 'route' => Checks::ROUTE_DATA_MASKING_ACCESS];
        }
        // The grant check under admins mode "all" is fixed by the admins rule; a baseline that has
        // no admins rule sends people to the Access tab instead.
        if ($id === Checks::ACCESS_GRANT_EXPIRY && $s->adminsMode === 'all'
            && empty($baseline['apply']['admins_mode_max'])) {
            return ['kind' => 'link', 'route' => Checks::ROUTE_DATA_MASKING_ACCESS];
        }

        return $fix;
    }

    private static function unknown(): array
    {
        return ['fail', self::UNKNOWN, 'unknown'];
    }

    // ------------------------------------------------------------------------------------------
    // masking.*
    // ------------------------------------------------------------------------------------------

    private static function modeReached(array $params, State $s): bool
    {
        return (self::MODE_RANK[$s->mode] ?? 0) >= (self::MODE_RANK[$params['min'] ?? 'on'] ?? 2);
    }

    /** What the masking mode means for callers, as one sentence. */
    private static function modeSentence(State $s): string
    {
        $masked = $s->mode === 'on' ? [] : self::maskedAlways($s);
        if ($masked !== []) {
            $last = array_pop($masked);

            return sprintf(
                '%s: values are masked only for %s.',
                $s->mode === 'preview' ? 'New keys get real values' : 'Masking is off',
                $masked === [] ? $last : implode(', ', $masked) . ' and ' . $last
            );
        }

        return match ($s->mode) {
            'on' => 'Masking is on.',
            'preview' => 'New keys get real values: nothing is masked yet.',
            default => 'Masking is off: values are not masked.',
        };
    }

    /** Who is masked although masking is not on. */
    private static function maskedAlways(State $s): array
    {
        $roles = count($s->enforcedRoles());
        $ai = count(array_filter($s->roles ?? [], static fn (array $r) => !empty($r['enforce_ai']) && empty($r['enforce'])));

        return array_values(array_filter([
            $roles > 0 ? self::plural($roles, 'role', 'roles') : null,
            $ai > 0 ? 'the AI sessions of ' . self::plural($ai, 'role', 'roles') : null,
            $s->adminsMasked ? 'admins' : null,
            $s->aiAdminsMasked && !$s->adminsMasked ? 'AI sessions of admins' : null,
        ]));
    }

    private static function maskingMode(array $params, State $s): array
    {
        $someRoles = $s->mode !== 'on' && $s->enforcedRoles() !== [];
        $detail = $s->mode === 'off' && self::maskedAlways($s) === [] ? 'Masking is off.' : self::modeSentence($s);
        if (!self::modeReached($params, $s)) {
            $answer = ['fail', $detail, $s->mode === 'preview' ? 'preview' : 'off'];
            if ($someRoles) {
                $answer[3] = ['roles_masked' => count($s->enforcedRoles())];
            }
            if ($someRoles && $s->keys !== null) {
                // Counts the keys that reach a column masking knows as sensitive.
                $answer[1] .= sprintf(' %d of %s masked.', $s->keys['masked'], self::plural($s->keys['total'], 'key', 'keys'));
                $answer[3] += ['keys_masked' => $s->keys['masked'], 'keys' => $s->keys['total']];
            }

            return $answer;
        }
        if ($s->covered === null || self::historyUnknown($s)) {
            return self::unknown();
        }
        // Columns of a database that was never scanned are not classified, so not masked.
        $never = self::neverScanned($s);
        if (self::nothingScanned($s)) {
            return ['fail', substr($detail, 0, -1) . ', but no database has been scanned yet.', 'not_scanned'];
        }
        if ($never !== []) {
            return ['fail', sprintf(
                '%s, but %s never been scanned: %s.',
                substr($detail, 0, -1),
                self::plural(count($never), 'database has', 'databases have'),
                self::names($never)
            ), 'partly_scanned', ['databases' => count($never)]];
        }

        return self::realValues($detail, $s);
    }

    /** With masking On: who gets personal data as it is stored all the same, and whether each has a reason. */
    private static function realValues(string $detail, State $s): array
    {
        if ($s->realReaders === null) {
            return self::unknown();
        }
        $all = RealReaders::count($s->realReaders);
        $open = RealReaders::count($s->realReaders, 'open');
        if ($open['callers'] > 0) {
            $with = $all['callers'] - $open['callers'];

            return ['fail', sprintf(
                '%s personal data as stored without a recorded reason (%s): %s.%s',
                self::plural($open['callers'], 'caller gets', 'callers get'),
                self::plural($open['columns'], 'column', 'columns'),
                self::names(array_column(array_filter($s->realReaders, static fn (array $r): bool => $r['open'] !== []), 'name')),
                $with === 0 ? '' : ' ' . self::plural($with, 'more has a recorded reason.', 'more have a recorded reason.')
            ), 'real_without_reason', ['callers' => $open['callers'], 'columns' => $open['columns'], 'with_reason' => $with]];
        }

        return $all['callers'] === 0 ? ['pass', $detail] : ['pass', sprintf(
            '%s, with %s: %s %s as stored, each with a recorded reason: %s.',
            substr($detail, 0, -1),
            self::plural($all['callers'], 'exception', 'exceptions'),
            $all['callers'] === 1 ? 'this caller gets' : 'these callers get',
            self::plural($all['columns'], 'personal column', 'personal columns'),
            self::names(array_column($s->realReaders, 'name'))
        ), 'reasons', $all];
    }

    /**
     * Agents who get personal columns as they are stored, with a reason or without: the title of the check has no
     * exceptions. Null when there are none.
     */
    private static function agentsWithRealValues(State $s): ?array
    {
        $found = array_values(array_filter($s->realReaders ?? [], static fn (array $r): bool => $r['way'] === Readers::AGENT));
        if ($found === []) {
            return $s->realReaders === null ? self::unknown() : null;
        }
        $n = RealReaders::count($found);
        $with = count(array_filter($found, static fn (array $r): bool => $r['open'] === []));

        return ['fail', sprintf(
            '%s real values of %s: %s.%s',
            self::plural($n['callers'], 'AI caller gets', 'AI callers get'),
            self::plural($n['columns'], 'column', 'columns'),
            self::names(array_column($found, 'name')),
            $with === 0 ? '' : ' ' . self::plural($with, 'has', 'have') . ' a recorded reason.'
        ), 'some_columns', $n + ['with_reason' => $with]];
    }

    /** @return list<array<string,mixed>> covered services with something to scan (not known to be empty) */
    private static function toScan(State $s): array
    {
        return array_values(array_filter($s->covered ?? [], fn (array $service) => empty($service['empty'])));
    }

    /** @return list<string> labels of covered services with something to scan that were never scanned successfully */
    private static function neverScanned(State $s): array
    {
        $out = [];
        foreach (self::toScan($s) as $service) {
            if ($service['last_scan_at'] === null) {
                $out[] = self::label($service);
            }
        }

        return $out;
    }

    /**
     * True when the scan history could not be read for some covered service: whether it was
     * scanned is then unknown (never "never scanned", never "scanned").
     */
    private static function historyUnknown(State $s): bool
    {
        foreach ($s->covered ?? [] as $service) {
            if (!empty($service['scan_unknown'])) {
                return true;
            }
        }

        return false;
    }

    /** True when there are databases to scan and none of them was ever scanned successfully. */
    private static function nothingScanned(State $s): bool
    {
        $never = count(self::neverScanned($s));

        return $never > 0 && $never === count(self::toScan($s));
    }

    /** True when there is no database to scan and no column is stored (from a service turned off since). */
    private static function nothingToScan(State $s): bool
    {
        return self::toScan($s) === [] && array_sum($s->verdicts ?? []) === 0;
    }

    /** The answer of the checks about scanned columns when nothingToScan(). */
    private static function noColumns(State $s): array
    {
        return ['na', empty($s->covered)
            ? 'No database services, so there are no columns to check.'
            : 'No database has tables yet, so there are no columns to check.'];
    }

    private static function notScannedYet(): array
    {
        return ['fail', 'No database has been scanned yet, so no column is classified.', 'not_scanned'];
    }

    /**
     * Every covered SQL service scanned successfully in the last N days, and its latest scan
     * read it. A database without tables is nothing to scan: it is not counted, only named.
     * Database services Data Masking cannot scan (MongoDB, DynamoDB, ...) make the check a hand
     * check ('manual'): "all databases scanned" is then not something DreamFactory can confirm.
     */
    private static function maskingScanned(array $params, State $s): array
    {
        if ($s->covered === null || $s->uncovered === null || self::historyUnknown($s)) {
            return self::unknown();
        }
        $services = self::toScan($s);
        $total = count($services);
        $empty = array_map([self::class, 'label'], array_values(array_filter($s->covered, fn (array $v) => !empty($v['empty']))));
        $noTables = $empty === [] ? null : sprintf('Nothing to scan in %s (no tables yet).', self::names($empty));
        $uncovered = array_map([self::class, 'label'], $s->uncovered);
        $handCheck = $uncovered === [] ? null : sprintf(
            "Data Masking can't scan %s: check %s by hand.",
            self::names($uncovered),
            count($uncovered) === 1 ? 'it' : 'them'
        );
        if ($total === 0) {
            return $handCheck === null ? ['na', $noTables ?? 'No database services to scan.'] : ['manual', $handCheck];
        }
        $days = (int)($params['days'] ?? 30);
        $since = $s->now - $days * 86400;
        $stale = [];
        $failed = [];
        foreach ($services as $service) {
            if (($service['scan_error'] ?? null) !== null) {
                $failed[] = self::label($service);
            } elseif ($service['last_scan_at'] === null || $service['last_scan_at'] < $since) {
                $stale[] = self::label($service);
            }
        }
        if ($failed !== [] || $stale !== []) {
            $parts = [];
            if ($failed !== []) {
                $parts[] = sprintf("The last scan couldn't read %s.", self::names($failed));
            }
            if ($stale !== []) {
                $parts[] = sprintf(
                    '%d of %d SQL services not scanned in the last %d days: %s.',
                    count($stale),
                    $total,
                    $days,
                    self::names($stale)
                );
            }

            return ['fail', implode(' ', $parts), $failed !== [] ? 'unread' : 'stale', [
                'unread' => count($failed),
                'stale' => count($stale),
                'databases' => $total,
                'days' => $days,
            ]];
        }
        $scanned = $total === 1
            ? "The SQL service was scanned in the last $days days."
            : "All $total SQL services were scanned in the last $days days.";
        if ($noTables !== null) {
            $scanned .= ' ' . $noTables;
        }

        return $handCheck === null ? ['pass', $scanned] : ['manual', $scanned . ' ' . $handCheck];
    }

    /**
     * With an unreadable scan history a count above zero still fails with its count; zero
     * cannot pass (maybe nothing was scanned), so it could not be checked.
     */
    private static function maskingReview(State $s): array
    {
        if ($s->verdicts === null || $s->covered === null) {
            return self::unknown();
        }
        $known = !self::historyUnknown($s);
        if ($known && self::nothingScanned($s)) {
            return self::notScannedYet();
        }
        $review = (int)($s->verdicts['review'] ?? 0);
        if ($review === 0) {
            if ($known && self::nothingToScan($s)) {
                return self::noColumns($s);
            }

            return $known ? ['pass', 'No columns waiting for review.'] : self::unknown();
        }

        $single = $s->enforcedRoles() !== [];

        return ['fail', sprintf('%s for review (%s).', self::plural($review, 'column waits', 'columns wait'), match ($s->mode) {
            'on' => 'masked until decided',
            'preview' => $single ? 'masked only for single roles: new keys get real values' : 'not masked yet: new keys get real values',
            default => $single ? 'masked only for single roles: masking is off' : 'not masked: masking is off',
        }), 'waiting', ['columns' => $review]];
    }

    /**
     * Columns the scan recognized nothing in. They are served as they are, so the check asks for a
     * person's word on them; maskingReview() is about the columns the scan is unsure of. A
     * person's "not personal" about a column that was found, or beside health data, counts once
     * it says why.
     */
    private static function maskingUndecided(State $s): array
    {
        if ($s->undecided === null || $s->withoutReason === null || $s->covered === null) {
            return self::unknown();
        }
        $known = !self::historyUnknown($s);
        if ($known && self::nothingScanned($s)) {
            return self::notScannedYet();
        }
        $noReason = self::noReason($s);
        if ($s->undecided === 0 && $noReason !== null) {
            return ['fail', $noReason, 'no_reason', ['count' => $s->withoutReason]];
        }
        if ($s->undecided === 0) {
            if ($known && self::nothingToScan($s)) {
                return self::noColumns($s);
            }

            return $known ? ['pass', 'Every column was recognized by the scan or decided by somebody.'] : self::unknown();
        }

        $detail = sprintf(
            'The scan recognized nothing in %s, and nobody has decided about %s yet.',
            self::plural($s->undecided, 'column', 'columns'),
            $s->undecided === 1 ? 'it' : 'them'
        );
        if ($s->unchecked !== []) {
            $detail .= sprintf(' Values not checked: %d (key columns, or too few values).', array_sum($s->unchecked));
        }

        return ['fail', $detail . ($noReason === null ? '' : ' ' . $noReason), 'undecided', ['count' => $s->undecided]
            + $s->unchecked + ($noReason === null ? [] : ['no_reason' => $s->withoutReason])];
    }

    /** Said by both checks about decisions, so that neither passes beside it; null where every one has its reason. */
    private static function noReason(State $s): ?string
    {
        return (int)$s->withoutReason === 0 ? null : sprintf(
            '%s marked not personal without a reason, although the scan found something or the table holds health data.',
            self::plural($s->withoutReason, 'column is', 'columns are')
        );
    }

    private static function maskingClasses(array $baseline, State $s): array
    {
        if ($s->adminCleared === null || $s->covered === null) {
            return self::unknown();
        }
        $known = !self::historyUnknown($s);
        if ($known && self::nothingScanned($s)) {
            return self::notScannedYet();
        }
        $count = 0;
        $labels = [];
        foreach ($baseline['protected_classes'] ?? [] as $class) {
            $n = (int)($s->adminCleared[$class] ?? 0);
            if ($n > 0) {
                $count += $n;
                $labels[] = Catalog::label($class);
            }
        }
        if ($count === 0) {
            if ($known && self::nothingToScan($s)) {
                return self::noColumns($s);
            }
            if ($known && null !== $noReason = self::noReason($s)) {
                return ['fail', $noReason, 'no_reason', ['count' => $s->withoutReason]];
            }

            return $known ? ['pass', sprintf(
                'No column detected as protected data (score %d or more) is marked not personal.',
                State::ADMIN_CLEARED_MIN_SCORE
            )] : self::unknown();
        }

        return ['fail', sprintf(
            '%s detected as %s (score %d or more) %s marked not personal.',
            self::plural($count, 'column', 'columns'),
            self::names($labels),
            State::ADMIN_CLEARED_MIN_SCORE,
            $count === 1 ? 'is' : 'are'
        ), 'marked_not_sensitive', ['columns' => $count, 'min_score' => State::ADMIN_CLEARED_MIN_SCORE]];
    }

    private static function maskingFormat(array $baseline, State $s): array
    {
        $rules = $baseline['apply']['formats'] ?? [];
        if (empty($rules)) {
            return ['na', 'No format requirements.'];
        }
        if ($s->formats === null) {
            return self::unknown();
        }
        $bad = [];
        $good = [];
        foreach ($rules as $rule) {
            $current = $s->formatOf($rule['class']);
            $label = Catalog::label($rule['class']);
            if ($current === null || !in_array($current, $rule['allowed'], true)) {
                $bad[] = sprintf(
                    '%s uses %s (allowed: %s)',
                    $label,
                    $current === null ? 'no format' : Catalog::formatLabel($current),
                    implode(', ', array_map([Catalog::class, 'formatLabel'], $rule['allowed']))
                );
            } else {
                $good[] = $label . ': ' . Catalog::formatLabel($current);
            }
        }
        foreach ($s->columnFormats ?? [] as $own) {
            // Two ways to write the same: the year.
            $format = $own['format'] === ColumnFormats::YEAR_ISO ? ColumnFormats::YEAR : $own['format'];
            if (!in_array($format, self::allowedFormats($rules, $own['class'], $format) ?? [$format], true)) {
                $bad[] = sprintf('%s of %s: %s', self::plural($own['columns'], 'column', 'columns'), Catalog::label($own['class']), Catalog::formatLabel($own['format']));
            }
        }
        if (empty($bad)) {
            return ['pass', implode('; ', $good) . '.'];
        }

        return ['fail', implode('; ', $bad) . '.', 'too_open', ['classes' => count($bad)]];
    }

    /**
     * What a baseline allows for a format chosen for single columns; null when it says nothing. The
     * parts of a date are judged by what it says about dates of birth, whatever the class.
     */
    private static function allowedFormats(array $rules, string $class, string $format): ?array
    {
        $allowed = array_column($rules, 'allowed', 'class');
        if (in_array($format, [ColumnFormats::YEAR, ColumnFormats::YEAR_MONTH], true)) {
            return $allowed['date_of_birth'] ?? $allowed[$class] ?? null;
        }

        return $format === ColumnFormats::NUMBER ? null : $allowed[$class] ?? null;
    }

    // ------------------------------------------------------------------------------------------
    // access.*
    // ------------------------------------------------------------------------------------------

    private static function accessAi(State $s): array
    {
        $single = array_filter($s->realColumns, static fn (string $key): bool => str_ends_with($key, ':ai'), ARRAY_FILTER_USE_KEY);
        $columns = array_sum(array_column($single, 'columns'));
        $few = $columns === 0 ? null : ['fail', sprintf('AI and MCP sessions get real values of %s.', self::plural($columns, 'column', 'columns')), 'some_columns', ['columns' => $columns]];
        // Also what an agent gets through the role behind it.
        $callers = self::agentsWithRealValues($s);
        if ($s->ai === 'masked') {
            return $callers ?? $few ?? ['pass', 'AI and MCP sessions get masked values.'];
        }
        // Where masking applies: of which roles with access, and of administrators or not.
        $values = EffectiveValues::with($s->accessRules());
        $some = static fn (Subject $who): bool => $values->sees($who, Catalog::TIER_IDENTITY);
        $open = array_filter($s->roles ?? [], static fn (array $r) => $some(Subject::role($r['role_id'], true)));
        $admins = array_filter([0, ...array_column($s->grants ?? [], 'admin_id')], static fn (int $id) => $some(Subject::admin($id, true))) !== [];
        if (!$s->aiAdminsMasked && array_filter($s->roles ?? [], static fn (array $r) => !empty($r['enforce_ai'])) === []) {
            return ['fail', 'AI and MCP sessions see the same values as admins.', 'same_as_admins'];
        }
        if ($open === [] && !$admins) {
            return $callers ?? $few ?? ['pass', 'AI and MCP sessions get masked values.'];
        }

        return ['fail', sprintf('AI and MCP sessions of %s see real values.', implode(' and ', array_filter([
            $open === [] ? null : self::plural(count($open), 'role', 'roles') . ' (' . self::names(array_column($open, 'name')) . ')',
            $admins ? 'admins' : null,
        ]))), 'some_ai', ['roles' => count($open)]];
    }

    private static function accessAdminsAll(State $s): array
    {
        $columns = $s->adminsMode === 'all' ? 0 : $s->realColumns['admins']['columns'] ?? 0;
        if ($columns > 0) {
            return ['fail', sprintf('All admins see real values of %s.', self::plural($columns, 'column', 'columns')), 'some_columns', ['columns' => $columns]];
        }

        return match ($s->adminsMode) {
            'all' => ['fail', 'All admins see real values.', 'all_admins'],
            'selected' => ['pass', 'Admins see real values only with a grant.'],
            default => ['pass', 'Admins see masked values.'],
        };
    }

    private static function accessGrantExpiry(array $baseline, State $s): array
    {
        $maxHours = (int)($baseline['apply']['grant_max_hours'] ?? 0);
        if ($maxHours <= 0) {
            return ['na', 'No grant limit.'];
        }
        if ($s->adminsMode === 'none') {
            return ['pass', 'No admin sees real values.'];
        }
        if ($s->adminsMode === 'all') {
            return ['fail', 'All admins see real values with no time limit.', 'all_admins'];
        }
        if ($s->grants === null) {
            return self::unknown();
        }
        $limit = $s->now + $maxHours * 3600 + self::GRANT_SLACK_SECONDS;
        $over = 0;
        $forever = 0;
        foreach ($s->grants as $grant) {
            if ($grant['expires_at'] === null) {
                $over++;
                $forever++;
            } elseif ($grant['expires_at'] > $limit) {
                $over++;
            }
        }
        $max = Time::hours($maxHours);
        if ($over === 0) {
            $active = count($s->grants);

            return ['pass', $active === 0
                ? 'No active admin grants.'
                : self::plural($active, 'active grant', 'active grants') . ", all within $max."];
        }
        $detail = self::plural($over, 'grant lasts', 'grants last') . " longer than $max";
        if ($forever > 0) {
            $detail .= $forever === $over ? ' (no end date)' : sprintf(' (%d with no end date)', $forever);
        }

        return ['fail', $detail . '.', 'too_long', ['grants' => $over, 'without_end' => $forever, 'max_hours' => $maxHours]];
    }

    private static function accessRolesRestricted(State $s): array
    {
        if ($s->roles === null) {
            return self::unknown();
        }
        $open = [];
        foreach ($s->roles as $role) {
            if ($role['enabled'] && $role['scope'] === 'all') {
                $open[] = $role['name'];
            }
        }
        $set = $open;
        $whole = count($open);
        $gets = [];
        foreach ($s->realColumns as $key => $single) {
            if ($single['restricted'] > 0 && preg_match('/^role:\d+$/D', (string)$key) === 1) {
                $open[] = $gets[] = $single['name'];
            }
        }
        // What new keys get, and what AI sessions of a role get, is not set for the role itself.
        foreach ($s->realReaders ?? [] as $reader) {
            if ($reader['role'] !== null && RealReaders::restricted($reader['places']) > 0) {
                $open[] = $gets[] = $reader['role'];
            }
        }
        $open = array_values(array_unique($open));
        if ($open === [] && $s->realReaders === null) {
            return self::unknown();
        }
        if (empty($open)) {
            return ['pass', 'No role sees restricted real values.'];
        }
        // Set for the role, and nothing it reads today is such a column, or each is covered for it.
        $later = $s->realReaders === null ? [] : array_values(array_diff($set, $gets));
        $now = array_values(array_diff($open, $later));
        $say = static fn (array $roles, string $one, string $more, string $what): string => $roles === [] ? '' : sprintf(
            '%s %s %s: %s.',
            self::plural(count($roles), 'role', 'roles'),
            count($roles) === 1 ? $one : $more,
            $what,
            self::names($roles)
        );

        return ['fail', trim($say($now, 'sees', 'see', 'restricted real values') . ' '
            . $say($later, 'is', 'are', 'set to get restricted real values of any column found later')), $whole === 0 ? 'some_columns' : 'roles_see_restricted', ['roles' => count($open)]];
    }

    private static function accessInactiveAdmins(array $params, State $s): array
    {
        if ($s->admins === null) {
            return self::unknown();
        }
        $days = (int)($params['days'] ?? 90);
        $since = $s->now - $days * 86400;
        $stale = [];
        foreach ($s->admins as $admin) {
            // Never signed in: counted from when the account was created.
            $last = $admin['last_login_at'] ?? $admin['created_at'] ?? null;
            if ($last === null || $last < $since) {
                $stale[] = $admin['name'];
            }
        }
        if ($stale === []) {
            return ['pass', count($s->admins) === 0
                ? 'No active admin accounts.'
                : "Every active admin signed in within the last $days days."];
        }

        return ['fail', sprintf(
            "%s not signed in for %d days: %s. Deactivate %s or remove admin rights.",
            self::plural(count($stale), 'admin has', 'admins have'),
            $days,
            self::names($stale),
            count($stale) === 1 ? 'the account' : 'the accounts'
        ), 'unused', ['admins' => count($stale), 'days' => $days]];
    }

    // ------------------------------------------------------------------------------------------
    // platform.*
    // ------------------------------------------------------------------------------------------

    private static function platformHttps(State $s): array
    {
        if ($s->platformValue('app_url_https') === true) {
            return ['pass', 'APP_URL uses https (certificates and TLS versions are not checked).'];
        }
        if ($s->platformValue('request_secure') === true) {
            return ['pass', 'Requests arrive over https; APP_URL still says http (certificates and TLS versions are not checked).'];
        }

        return ['fail', 'APP_URL does not use https. Serve DreamFactory over TLS and set APP_URL to the https address.', 'no_https'];
    }

    private static function platformDebug(State $s): array
    {
        return $s->platformValue('debug') === true
            ? ['fail', 'APP_DEBUG is on: error responses include stack traces. Set APP_DEBUG=false.', 'on']
            : ['pass', 'APP_DEBUG is off.'];
    }

    /**
     * An idle session must not come back without signing in after max_minutes: the token must
     * expire by then (DF_JWT_TTL) and an expired token must no longer be renewable
     * (DF_JWT_REFRESH_TTL, counted from the sign-in: DreamFactory renews expired tokens without
     * credentials until then).
     */
    private static function platformSessionTtl(array $params, State $s): array
    {
        $max = (int)($params['max_minutes'] ?? 60);
        if ($s->platformValue('forever_sessions') === true) {
            return ['fail', 'Sessions that never expire are allowed. Set DF_ALLOW_FOREVER_SESSIONS=false.', 'never_expires', ['max_minutes' => $max]];
        }
        $ttl = $s->platformValue('jwt_ttl');
        $refresh = $s->platformValue('jwt_refresh_ttl');
        $problems = [];
        $settings = [];
        if ($ttl === null || $ttl > $max) {
            $problems[] = $ttl === null ? 'session tokens never expire' : "session tokens last $ttl minutes";
            $settings[] = 'DF_JWT_TTL';
        }
        if ($refresh === null || $refresh > $max) {
            $problems[] = $refresh === null
                ? 'expired tokens can be renewed without signing in, with no time limit'
                : "expired tokens can be renewed without signing in for $refresh minutes";
            $settings[] = 'DF_JWT_REFRESH_TTL';
        }
        if ($problems !== []) {
            return ['fail', sprintf(
                '%s. Set %s to %d or less.',
                ucfirst(implode(', and ', $problems)),
                implode(' and ', $settings),
                $max
            ), $ttl === null || $refresh === null ? 'never_expires' : 'too_long', [
                'token_minutes' => $ttl,
                'renew_minutes' => $refresh,
                'max_minutes' => $max,
            ]];
        }

        return ['pass', "Tokens last $ttl minutes and can't be renewed later than $refresh minutes after signing in."];
    }

    private static function platformCors(State $s): array
    {
        $count = $s->platformValue('cors_wildcard');
        if ($count === null) {
            return self::unknown();
        }
        if ($count === 0) {
            return ['pass', 'No enabled CORS rule allows every origin.'];
        }

        return ['fail', self::plural($count, 'enabled CORS rule allows', 'enabled CORS rules allow') . ' every origin (*).', 'any_origin', ['rules' => $count]];
    }

    private static function platformRateLimit(State $s): array
    {
        if ($s->platformValue('limits_installed') !== true) {
            return ['fail', 'API limits are not installed on this instance.', 'not_installed'];
        }
        $active = $s->platformValue('limits_active');
        if ($active === null) {
            return self::unknown();
        }
        if ($active === 0) {
            return ['fail', 'No active API limits.', 'none'];
        }

        return ['pass', self::plural($active, 'active API limit', 'active API limits') . '.'];
    }

    /**
     * Reads from every covered SQL database are logged: the MongoDB request log (every API
     * request), or Logstash mapped to the read events of each covered service (State::loggedReads).
     * A Logstash service subscribed to other events does not count. Without either, DreamFactory's
     * own request log counts when it has every read this baseline asks for (requestLog()).
     */
    private static function platformAudit(array $params, State $s): array
    {
        if ($s->platformValue('mongo_logs') === true) {
            return ['pass', 'Every API request is logged to the MongoDB request log.', 'mongo_log'];
        }
        $reads = $s->platformValue('logged_reads');
        if (!is_array($reads)) {
            return self::unknown();
        }
        $total = count($reads);
        if ($total === 0) {
            return ['na', 'No SQL database services.'];
        }
        $missing = array_keys(array_filter($reads, fn ($logged) => $logged !== true));
        if ($missing === []) {
            return ['pass', $total === 1
                ? 'Logstash logs reads from the SQL service.'
                : "Logstash logs reads from all $total SQL services.", 'logstash', ['databases' => $total]];
        }
        if (isset($s->errors['platform.request_log'])) {
            return self::unknown();
        }
        $log = $s->platformValue('request_log');
        if (is_array($log)) {
            return self::requestLog($log, $params, State::readEvents((string)$missing[0])[2]);
        }
        $example = State::readEvents((string)$missing[0])[2];
        if (count($missing) < $total) {
            return ['fail', sprintf(
                'Logstash logs reads from %d of %d SQL services. Not logged: %s. Subscribe Logstash to %s.',
                $total - count($missing),
                $total,
                self::names($missing),
                $example
            ), 'logstash_partly', ['logged' => $total - count($missing), 'databases' => $total]];
        }
        $events = $s->platformValue('logstash_events');
        if (is_int($events) && $events > 0) {
            return ['fail', "Logstash logs no database reads. Subscribe it to each database's events, e.g. $example.", 'logstash_no_reads'];
        }
        if ($s->platformValue('service_reports') === true) {
            return ['fail', "Only service changes are recorded (Service Reports). Add a Logstash service and subscribe it to each database's events, e.g. $example.", 'service_reports'];
        }

        return ['fail', "Reads are not logged. Add a Logstash service and subscribe it to each database's events, e.g. $example.", 'not_logged'];
    }

    /**
     * DreamFactory's request log has every call to an API, so every database read through one. It
     * is enough when it has calls and goes on getting them, keeps them as long as the baseline
     * asks (param min_days), and nothing on the instance is set up to read databases from inside
     * the server: scripts, scheduled tasks and built APIs do that without a call of their own.
     */
    private static function requestLog(array $log, array $params, string $example): array
    {
        if ($log['stopped']) {
            return ['fail', "DreamFactory's request log is missing recent calls to a database. See the DreamFactory log.", 'request_log_stopped', [
                'last' => Time::iso($log['last']),
            ]];
        }
        if ($log['since'] === null) {
            return ['fail', "DreamFactory's request log is on and holds no call yet.", 'request_log_empty'];
        }
        $days = $log['days'];
        $min = (int)($params['min_days'] ?? 0);
        $facts = ['since' => Time::iso($log['since']), 'days' => $days, 'setting' => self::LOG_SETTING];
        $has = sprintf("DreamFactory's request log has the calls to your APIs since %s UTC", gmdate('Y-m-d H:i', $log['since']));
        $kept = $days === 0 ? 'keeps them' : 'deletes each after ' . self::plural($days, 'day', 'days');
        if ($days !== 0 && $days < $min) {
            return ['fail', "$has and $kept. Set " . self::LOG_SETTING . " to $min or more (0 keeps them forever).",
                'request_log_short', $facts + ['min_days' => $min]];
        }
        if ($log['inside'] > 0) {
            return ['fail', sprintf(
                "%s and %s. It does not have what scripts, scheduled tasks and built APIs read inside the server (%d active). "
                . "Subscribe a Logstash service to each database's events, e.g. %s.",
                $has,
                $kept,
                $log['inside'],
                $example
            ), 'request_log_inside', $facts + ['inside' => $log['inside']]];
        }

        return ['pass', "$has and $kept. It leaves out the values callers searched for, the rows they got, and reads inside the server without a call.",
            'request_log', $facts];
    }

    /**
     * The super admin rule: with a super admin designated (df-compliance's df:root_admin), only
     * that admin can give access to real values or lower the masking mode (On to Preview or Off).
     * Without one, every full admin can do both. The command keeps its df-compliance name.
     */
    private static function platformRootAdmin(State $s): array
    {
        if ($s->platformValue('compliance_installed') !== true) {
            return ['fail', 'Every admin can give access to real values and lower the masking mode. '
                . 'Install df-compliance and designate a super admin (php artisan df:root_admin --admin_id=<id>).', 'not_installed'];
        }
        $root = $s->platformValue('root_admin');
        if ($root === null) {
            return self::unknown();
        }

        return $root
            ? ['pass', 'A super admin is designated: only they can give access to real values or lower the masking mode.']
            : ['fail', 'No super admin: every admin can give access to real values and lower the masking mode. '
                . 'Run php artisan df:root_admin --admin_id=<id>.', 'none'];
    }

    private static function platformOpenRegistration(State $s): array
    {
        $open = $s->platformValue('open_registration');
        if (!is_array($open)) {
            return self::unknown();
        }
        if ($open === []) {
            return ['pass', 'Open registration is off.'];
        }

        return ['fail', sprintf(
            'Open registration is on for %s: anyone can create an account. Turn it off in the service settings.',
            self::names($open)
        ), 'open', ['services' => count($open)]];
    }

    private static function platformLogRetention(array $params, State $s): array
    {
        $min = (int)($params['min_days'] ?? 365);
        $days = $s->platformValue('activity_retention_days');
        if (!is_int($days)) {
            return self::unknown();
        }
        if ($days === 0) {
            return ['pass', 'Masking activity is kept forever.'];
        }
        if ($days >= $min) {
            return ['pass', "Masking activity is kept for $days days."];
        }

        return ['fail', "Masking activity is deleted after $days days. Set DF_MASKING_ACTIVITY_RETENTION_DAYS to $min or more (0 keeps it forever).", 'too_short', ['days' => $days, 'min_days' => $min]];
    }

    /** How long DreamFactory's request log, where every read through an API is, keeps a call. */
    private static function requestLogRetention(array $params, State $s): array
    {
        $min = (int)($params['min_days'] ?? 365);
        if (isset($s->errors['platform.request_log'])) {
            return self::unknown();
        }
        $log = $s->platformValue('request_log');
        $elsewhere = $s->platformValue('logged_reads');
        if ($s->platformValue('mongo_logs') === true || (is_array($elsewhere) && $elsewhere !== [] && array_filter($elsewhere, static fn ($logged): bool => $logged !== true) === [])) {
            return ['na', 'Another log has the reads. How long it keeps them is set there.', 'other_log'];
        }
        if (!is_array($log)) {
            return ['na', "DreamFactory's request log is not on. Another log of the reads has its own retention.", 'request_log_off'];
        }
        $facts = ['days' => $log['days'], 'min_days' => $min, 'setting' => self::LOG_SETTING];

        return match (true) {
            $log['days'] === 0 => ['pass', "DreamFactory's request log keeps the calls to your APIs until somebody deletes them.", 'kept', $facts],
            $log['days'] >= $min => ['pass', "DreamFactory's request log keeps the calls to your APIs for {$log['days']} days.", 'kept', $facts],
            default => ['fail', "DreamFactory's request log deletes a call after " . self::plural($log['days'], 'day', 'days') . '. The rule is about records of what the '
                . 'baseline asks for; who counts the log of reads among them sets ' . self::LOG_SETTING . " in the .env file of the server to $min or more (0 keeps the calls forever), or keeps a copy elsewhere.",
                'too_short', $facts],
        };
    }

    // ------------------------------------------------------------------------------------------
    // Text helpers
    // ------------------------------------------------------------------------------------------

    /** A service's label as the admin UI shows it (its name when it has none). */
    private static function label(array $service): string
    {
        $label = trim((string)($service['label'] ?? ''));

        return $label !== '' ? $label : (string)($service['name'] ?? '');
    }

    private static function plural(int $n, string $one, string $many): string
    {
        return $n . ' ' . ($n === 1 ? $one : $many);
    }

    /** Every name, "a, b, c": a report leaves nothing out. */
    private static function names(array $names): string
    {
        return implode(', ', array_unique($names));
    }
}
