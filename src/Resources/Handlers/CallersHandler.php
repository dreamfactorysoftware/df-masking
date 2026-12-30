<?php

namespace DreamFactory\Core\Masking\Resources\Handlers;

use DreamFactory\Core\Exceptions\BadRequestException;
use DreamFactory\Core\Exceptions\ConflictResourceException;
use DreamFactory\Core\Exceptions\NotFoundException;
use DreamFactory\Core\Masking\Callers\CallerList;
use DreamFactory\Core\Masking\Callers\CallerPlan;
use DreamFactory\Core\Masking\Callers\ColumnPlan;
use DreamFactory\Core\Masking\Callers\FirstDefaults;
use DreamFactory\Core\Masking\Callers\Gets;
use DreamFactory\Core\Masking\Callers\Preview;
use DreamFactory\Core\Masking\Callers\Reach;
use DreamFactory\Core\Masking\Callers\ScriptReads;
use DreamFactory\Core\Masking\Support\Access;
use DreamFactory\Core\Masking\Support\AccessRules;
use DreamFactory\Core\Masking\Support\Activity;
use DreamFactory\Core\Masking\Support\Caller;
use DreamFactory\Core\Masking\Support\CallerColumns;
use DreamFactory\Core\Masking\Support\Catalog;
use DreamFactory\Core\Masking\Support\ColumnFormats;
use DreamFactory\Core\Masking\Support\ColumnGroups;
use DreamFactory\Core\Masking\Support\Coverage;
use DreamFactory\Core\Masking\Support\EffectiveValues;
use DreamFactory\Core\Masking\Support\PolicyVersion;
use DreamFactory\Core\Masking\Support\Retry;
use DreamFactory\Core\Masking\Support\RoleEnforcement;
use DreamFactory\Core\Masking\Support\ScanHistory;
use DreamFactory\Core\Masking\Support\Sentences;
use DreamFactory\Core\Masking\Support\Settings;
use DreamFactory\Core\Masking\Support\Subject;
use DreamFactory\Core\Masking\Support\Tables;
use DreamFactory\Core\Masking\Support\Time;
use DreamFactory\Core\Masking\Support\Undo;
use Illuminate\Support\Facades\DB;

/**
 * GET/PATCH system/data_masking/callers: masked or real for every caller, and for new keys.
 *
 * POST callers/preview: what a PATCH would change, before it is one.
 *
 * It shows and changes the settings of data_masking and data_masking/access (mode, admins, ai,
 * roles) in other words, plus those that mask administrators and AI sessions in every mode, and
 * single columns a caller gets otherwise than in general (Callers\ColumnPlan). A
 * PATCH changes the callers it names; everybody else keeps what they get (CallerPlan). It is
 * written as a whole or not at all, and answers with `previous`: sent back as the body of another
 * PATCH, it restores every setting it touched.
 *
 * Masking somebody needs a system administrator, giving real values the super admin, as in access.
 */
final class CallersHandler
{
    public const STALE_MESSAGE = 'Who gets masked values changed since you loaded it. Reload and try again.';
    public const SCAN_FIRST_MESSAGE = 'Scan your databases before masking anybody.';

    private const BLOCKED = 'Blocked an attempt to change who gets masked values';
    private const VALUES = [CallerPlan::MASKED, CallerPlan::REAL];

    /** In place of a word of Gets::form(): it comes as it is stored because nobody has decided. */
    public const UNDECIDED = 'undecided';

    /** The kind of a role named with `who` that nobody calls with yet. */
    private const ROLE = 'role';

    /** Most single columns of one caller in a PATCH, and most named in a row of the activity log. */
    private const MAX_COLUMNS = 5000;
    private const MAX_NAMED = 100;

    /** The settings `restore` holds, besides the roles and the single columns. */
    private const RESTORED = ['mode' => Settings::MODES, 'ai' => Settings::AI_MODES, 'admins_mode' => Settings::ADMINS_MODES];

    private const ROLE_FLAGS = ['enabled', 'enforce', 'enforce_ai', 'apply_always', 'set_by_turn_on'];

    /** @throws BadRequestException|NotFoundException */
    public function get(?string $service = null, ?string $table = null): array
    {
        if (($service === null) !== ($table === null)) {
            throw new BadRequestException('Send service and table together to ask about one table.');
        }
        if ($service !== null) {
            $info = Coverage::byName($service);
            if ($info === null || !$info['covered']) {
                throw new NotFoundException("'$service' is not a database service Data Masking covers.");
            }
            $service = $info['name'];
        }
        FirstDefaults::ensure();
        $reach = new Reach($service, $table);

        return $this->state(AccessRules::stored(), $reach, CallerList::all($reach), $service, $table);
    }

    private function state(AccessRules $rules, Reach $reach, array $callers, ?string $service = null, ?string $table = null): array
    {
        $lastRead = CallerList::lastReads($service, $table);
        $lastTest = CallerList::lastReads($service, $table, true);
        $waiting = ColumnGroups::toDecide($reach->services(), $table);
        $reach->load(array_column($waiting, 'place'));
        $gets = new Gets($rules, $reach);
        $byServer = CallerColumns::byServer();
        $out = [];
        foreach ($callers as $caller) {
            $values = self::valuesOf($rules, $caller['subject']);
            $granted = $caller['subject']->admin ? self::adminsWithReal($rules, $caller['subject']->ai) : null;
            if ($granted !== null && count($granted) === count($caller['people'])) {
                $values['values'] = CallerPlan::REAL; // each of them has a grant
            }
            $exceptions = $caller['active'] ? $gets->exceptions($caller['subject']) : [];
            if ($caller['services'] !== null) {
                $exceptions = array_values(array_filter($exceptions, static fn (string $p) => in_array($reach->serviceName(CallerColumns::parts($p)[0]), $caller['services'], true)));
            }
            $out[] = [
                'kind' => $caller['kind'],
                'id' => $caller['id'],
                'name' => $caller['name'],
                'role_id' => $caller['role_id'],
                'role' => $caller['role_id'] === null ? null : $reach->roleName($caller['role_id']),
                'active' => $caller['active'],
                'via' => $caller['via'],
                'values' => $values['values'],
                'except_restricted' => $values['except_restricted'],
                'own' => self::hasOwn($rules, $caller['subject']),
                'people' => $caller['people'],
                'created_by' => $caller['created_by'] ?? null,
                'people_real' => $granted,
                'exceptions' => array_map(static fn (string $place): array => self::named($reach, $place) + [
                    'class' => self::classAt($gets, $reach, $caller['subject'], $place),
                    'values' => self::word($form = $gets->form($caller['subject'], $place)),
                    'for_link' => !in_array($form, [Gets::HELD, Gets::NOTHING], true) && $gets->classOf($caller['subject'], $place) !== null && !$reach->column($place)?->sensitive,
                ] + self::formatIn($form) + self::viaOf($rules, $byServer, $caller['subject'], $place), $exceptions),
                'reads' => $this->reads($gets, $reach, $caller, $exceptions, $table !== null),
                'waiting' => array_map(static fn (array $one): array => array_diff_key($one, ['place' => 1, 'service_id' => 1]), ColumnGroups::probable($waits = self::waits($waiting, $gets, $reach, $caller))),
                'to_check' => count($waits),
                'decided' => self::decidedNow($gets, $reach, $caller),
                'last_read_at' => $lastRead($caller),
                'last_test_at' => $lastTest($caller),
                'shared_with' => self::sharing($caller, $callers),
            ];
        }

        return [
            'new_keys' => $rules->mode === 'on' ? CallerPlan::MASKED : CallerPlan::REAL,
            'scripts' => $rules->mode === 'on' ? CallerPlan::MASKED : CallerPlan::REAL,
            'new_keys_columns' => self::columnsOfNewKeys($rules, $reach, $gets),
            'callers' => $out,
            'defaults' => FirstDefaults::question($rules),
            'version' => self::version($rules),
        ];
    }

    /**
     * The columns that wait for a decision and come as they are stored for the caller (ColumnGroups::toDecide()), without
     * those somebody gave to this caller. For
     * administrators where a grant decides: those without one do not count, as in `reads`.
     *
     * @return list<array>
     */
    private static function waits(array $waiting, Gets $gets, Reach $reach, array $caller): array
    {
        $out = [];
        foreach ($caller['active'] ? $waiting : [] as $one) {
            if (($caller['services'] === null || in_array($one['service'], $caller['services'], true))
                && $reach->mayRead($caller['subject'], $one['service_id'], $one['table']) && $gets->column($caller['subject'], $one['place'])
                && !$gets->isAnswered($caller['subject'], $one['place'])) {
                $out[] = $one;
            }
        }

        return $out;
    }

    /**
     * Columns somebody still has to decide about for everybody, and that this caller was given all the same.
     *
     * @return list<array{service:string,table:string,column:string}>
     */
    private static function decidedNow(Gets $gets, Reach $reach, array $caller): array
    {
        $who = $caller['subject'];
        $out = [];
        foreach ($caller['active'] && !$who->admin ? $gets->places($who) : [] as $place) {
            [$service, $table] = CallerColumns::parts($place);
            if ($gets->isAnswered($who, $place) && $reach->covers($place) && ($caller['services'] === null || in_array($reach->serviceName($service), $caller['services'], true))
                && $reach->mayRead($who, $service, $table) && $reach->isOpen($place)) {
                $out[] = self::named($reach, $place);
            }
        }

        return $out;
    }

    /**
     * Columns that were settled for a caller, or are not any more, without anybody getting anything else now: they
     * came as they are stored already, and nobody had decided about them.
     *
     * @return list<array{caller:array,columns:list<array{service:string,table:string,column:string,from:string,to:string}>}> from and to: undecided, real
     */
    public static function settled(AccessRules $before, AccessRules $after, array $callers, Reach $reach): array
    {
        [$was, $is] = [new Gets($before, $reach), new Gets($after, $reach)];
        $out = [];
        foreach ($callers as $caller) {
            $who = $caller['subject'];
            if ($who->admin) {
                continue;
            }
            $columns = [];
            $places = array_values(array_unique([...$was->places($who), ...$is->places($who)]));
            $reach->load($places);
            foreach ($places as $place) {
                [$service, $table] = CallerColumns::parts($place);
                if ($was->isAnswered($who, $place) !== $is->isAnswered($who, $place) && Gets::changeOfForm($was, $is, $who, $place) === null
                    && $is->column($who, $place) && $reach->mayRead($who, $service, $table) && $reach->isOpen($place)) {
                    $given = $is->isAnswered($who, $place);
                    $columns[] = self::named($reach, $place) + ['from' => $given ? self::UNDECIDED : Gets::REAL, 'to' => $given ? Gets::REAL : self::UNDECIDED];
                }
            }
            if ($columns !== []) {
                $out[] = ['caller' => $caller, 'columns' => $columns];
            }
        }

        return $out;
    }

    /**
     * Single columns that new keys and scripts get otherwise than `new_keys` says.
     *
     * @return list<array{service:string,table:string,column:string,class:?string,values:string}>
     */
    private static function columnsOfNewKeys(AccessRules $rules, Reach $reach, Gets $gets): array
    {
        $who = Subject::role(null);
        $places = array_map('strval', array_keys($rules->columns[Subject::NEW_KEYS] ?? []));
        $reach->load($places);

        return array_values(array_map(
            static fn (string $place): array => self::named($reach, $place) + [
                'class' => self::classAt($gets, $reach, $who, $place),
                'values' => self::word($gets->form($who, $place)),
            ] + self::formatIn($gets->form($who, $place)),
            array_filter($places, static fn (string $place): bool => $reach->column($place) !== null && $reach->covers($place) && $gets->isException($who, $place))
        ));
    }

    /** @return array{service:string,table:string,column:string} */
    private static function named(Reach $reach, string $place): array
    {
        [$service, $table, $column] = CallerColumns::parts($place);

        return ['service' => $reach->serviceName($service) ?? (string)$service, 'table' => $table, 'column' => $column];
    }

    /** real, masked or held, for a word of Gets::form(). */
    private static function word(string $form): string
    {
        return str_starts_with($form, Gets::FORMAT) ? CallerPlan::MASKED : $form;
    }

    /** Says of a column that the server covered it for the caller, or for the role behind an AI session. */
    private static function viaOf(AccessRules $rules, array $byServer, Subject $who, string $place): array
    {
        foreach ([$who, $who->behind()] as $one) {
            if (isset($rules->columns[$one->key()][$place])) {
                return isset($byServer[$one->key()][$place]) ? ['via' => CallerColumns::BY_SERVER] : [];
            }
        }

        return [];
    }

    /** @return array{format?:string} the format of the caller's own, where there is one */
    private static function formatIn(string $form): array
    {
        return str_starts_with($form, Gets::FORMAT) ? ['format' => substr($form, strlen(Gets::FORMAT))] : [];
    }

    private static function classAt(Gets $gets, Reach $reach, Subject $who, string $place): ?string
    {
        $row = $reach->column($place);
        $class = $row !== null && $row->sensitive ? $row->class : $gets->classOf($who, $place);

        return Catalog::has($class) ? (string)$class : null;
    }

    /** @return array{values:string,except_restricted:bool} */
    private static function valuesOf(AccessRules $rules, Subject $who): array
    {
        $profile = CallerPlan::profile($rules, $who);

        return ['values' => in_array($profile, ['real', 'partly'], true) ? CallerPlan::REAL : CallerPlan::MASKED, 'except_restricted' => $profile === 'partly'];
    }

    /** Whether something is set for this caller, or it gets what new keys get. */
    private static function hasOwn(AccessRules $rules, Subject $who): bool
    {
        if ($who->admin) {
            return $who->ai ? $rules->aiAdminsMasked || $rules->adminsMasked || $rules->ai === 'same_as_admins' : $rules->adminsMasked || $rules->adminsMode !== 'none';
        }
        $role = $rules->role($who->roleId);

        return $role['enabled'] || $role['enforce'] || $role['apply_always'] || ($who->ai && $role['enforce_ai']);
    }

    /** @return list<array{name:string,until:?string}>|null administrators with a grant, when that is what decides; null: all of them get the same */
    private static function adminsWithReal(AccessRules $rules, bool $ai): ?array
    {
        if (CallerPlan::profile($rules, Subject::admin(null, $ai)) !== 'mixed') {
            return null;
        }
        $names = DB::table('user')->whereIn('id', array_keys($rules->grants))->where('is_sys_admin', true)->where('is_active', true)
            ->whereNotExists(static function ($q): void {
                $q->select(DB::raw(1))->from('user_to_app_to_role')->whereColumn('user_to_app_to_role.user_id', 'user.id');
            })
            ->orderBy('name')->get(['id', 'name', 'first_name', 'last_name', 'email']);

        return $names->map(static fn (object $row) => [
            'name' => \DreamFactory\Core\Masking\Baselines\State::personName($row), 'until' => Time::iso($rules->grants[(int)$row->id]),
        ])->all();
    }

    /** The tables with sensitive columns a caller can read, or the one asked about, refused or not. */
    private function reads(Gets $gets, Reach $reach, array $caller, array $exceptions, bool $one): array
    {
        $who = $caller['subject'];
        $tables = !$caller['active'] ? [] : ($who->admin ? $reach->tables() : $reach->ofRole($caller['role_id']));
        if ($caller['services'] !== null) {
            $tables = array_filter($tables, static fn (array $t) => in_array($t['service'], $caller['services'], true));
        }
        // Keys masked for this caller only, for the sake of a linked key, by table.
        $more = [];
        foreach ($exceptions as $place) {
            if (!$reach->column($place)?->sensitive) {
                [$service, $table] = CallerColumns::parts($place);
                $more[$service . '|' . $table][] = $place;
            }
        }
        $out = [];
        foreach ($one ? $reach->tables() : $tables as $at => $table) {
            $key = $table['service_id'] . '|' . $table['table'];
            // Administrators with a grant are named in people_real; the entry is about the others.
            $columns = array_map(fn (object $row): array => isset($tables[$at])
                ? $this->columnFor($gets, $who, $row, $row->class, $gets->isException($who, $row->place))
                : $this->column($row, $row->class, 'refused', false), $table['columns']);
            $out[] = [
                'service' => $table['service'],
                'table' => $table['table'],
                'columns' => array_merge($columns, $this->linkedKeys($gets, $reach, $who, $more[$key] ?? [])),
            ];
            unset($more[$key]);
        }
        foreach ($more as $places) { // nothing else in these tables is sensitive
            $first = self::named($reach, $places[0]);
            $out[] = ['service' => $first['service'], 'table' => $first['table'], 'columns' => $this->linkedKeys($gets, $reach, $who, $places)];
        }

        return $out;
    }

    /** @param list<string> $places */
    private function linkedKeys(Gets $gets, Reach $reach, Subject $who, array $places): array
    {
        return array_map(fn (string $place): array => $this->columnFor($gets, $who, $reach->column($place), $gets->classOf($who, $place), true), $places);
    }

    private function columnFor(Gets $gets, Subject $who, object $row, ?string $class, bool $exception): array
    {
        $form = $gets->form($who, $row->place);

        $column = $this->column($row, $class, self::word($form), $exception, self::ownFormat($gets, $row->place, $form, $class));

        // Somebody decided for this caller.
        return $form === Gets::NOTHING ? array_replace($column, ['format' => CallerColumns::NOTHING, 'waits' => false]) : $column;
    }

    /** The format where it is not that of the column for everybody. */
    private static function ownFormat(Gets $gets, string $place, string $form, ?string $class): ?string
    {
        return $form === Gets::HELD || str_starts_with($form, Gets::FORMAT) ? $gets->formatFor($place, $form, $class) : null;
    }

    /** @var array<string,array{format:string,example:?string}> dm_column id, class and format => how it is masked */
    private array $masks = [];

    private ?ColumnHandler $examples = null;

    /** Real values are never shown: format and example are null for a column that comes as it is stored. */
    public function column(object $row, ?string $class, string $gets, bool $exception, ?string $format = null): array
    {
        $class = Catalog::has($class) ? (string)$class : null;
        $mask = ['format' => null, 'example' => null];
        if (in_array($gets, [CallerPlan::MASKED, Gets::HELD], true)) {
            $mask = $this->masks[$row->id . '|' . $class . '|' . $format] ??= self::maskOf($row, $class, $this->examples ??= new ColumnHandler(), $format);
        }

        return ['name' => (string)$row->column_name, 'class' => $class, 'gets' => $gets, 'exception' => $exception, 'waits' => $row->verdict === 'review'] + $mask;
    }

    /** @return array{format:string,example:?string} */
    private static function maskOf(object $row, ?string $class, ColumnHandler $examples, ?string $format = null): array
    {
        if ($format !== null) {
            return ['format' => $format, 'example' => $examples->exampleAs($row, $class, $format)];
        }
        if ($class === null) {
            return ['format' => 'redact', 'example' => null];
        }
        $as = clone $row;
        $as->class = $class;

        return ['format' => ColumnFormats::of($as), 'example' => $examples->exampleOf($as, $class)];
    }

    /** Names of the callers a change of this one changes as well. */
    private static function sharing(array $caller, array $callers): array
    {
        $also = [$caller['switch'], $caller['switch'] . ':ai'];
        $names = [];
        foreach ($callers as $other) {
            if (in_array($other['switch'], $also, true) && ($other['kind'] !== $caller['kind'] || $other['id'] !== $caller['id'])) {
                $names[] = $other['name'];
            }
        }

        return array_values(array_unique($names));
    }

    public static function version(AccessRules $rules): string
    {
        $roles = array_filter($rules->roles, static fn (array $r) => $r['scope'] !== 'except_restricted' || in_array(true, $r, true)); // without settings: as if not stored
        $roles = array_map(static fn (array $r) => array_replace(AccessRules::NO_ROLE, $r), $roles);
        ksort($roles);
        $grants = $rules->grants;
        ksort($grants);
        $state = [$rules->mode, $rules->ai, $rules->adminsMode, $rules->adminsMasked, $rules->aiAdminsMasked, $roles, $grants];
        if ($rules->columns !== []) {
            $columns = $rules->columns;
            ksort($columns);
            foreach ($columns as &$places) {
                ksort($places);
            }
            unset($places);
            $state[] = hash('sha256', serialize($columns)); // names may be in any encoding
        }

        return substr(hash('sha256', json_encode($state)), 0, 20);
    }

    /**
     * PATCH callers {changes?: [{kind, id, values?, except_restricted?, columns?, links?}], column?, links?,
     * new_keys?, new_keys_columns?, defaults_answered?, version?}, or the `previous` of an earlier answer, as it is or as
     * {previous: ...}.
     *
     * `columns` of a change: [{service, table, column, values: masked|real|null}], single columns
     * otherwise than the caller gets them in general, null: no longer. `column`: one column for
     * everybody who can read it; with {new_keys: true} for new keys and scripts as well. `new_keys_columns`:
     * [{service, table, column, values}] only for keys made from now on and for scripts, whatever `new_keys` is;
     * a new key gets it with a role made from now on, or one that cannot read the column yet. `links`: keys linked to each other come alike, `masked` (as it is
     * when nothing is sent) or `real`; `keep` leaves them.
     *
     * For a role and for new keys, `values` can also be `held`: nothing of a column nobody has decided about, until
     * somebody does. With `masked`, `format` is one of the formats of the column for this caller only; without it, the
     * column comes as for everybody who gets it masked. A change can name the role itself with `who` (role:4,
     * role:4:ai) in place of kind and id, also a role no key has yet.
     *
     * @throws BadRequestException|NotFoundException|ConflictResourceException|\DreamFactory\Core\Exceptions\ForbiddenException
     */
    public function patch(array $payload): array
    {
        $blocked = self::BLOCKED;
        Guard::denyAi($blocked);
        $payload = self::checked($payload);

        return AccessHandler::locked(fn (): array => $this->carryOut($payload, $blocked), self::STALE_MESSAGE);
    }

    /**
     * A PATCH in the name of somebody without a session. Who calls this has checked that they may, real values
     * included, runs it inside AccessHandler::locked(), and may put a transaction around it.
     *
     * @param array $body of patch()
     * @return array as patch()
     * @throws BadRequestException|NotFoundException|ConflictResourceException
     */
    public function apply(array $body, string $byName): array
    {
        return Activity::by($byName, fn (): array => $this->carryOut(self::checked($body), null));
    }

    /**
     * Puts back settings a change touched (`restore` of a `previous`), with the checks of a PATCH. Runs
     * inside AccessHandler::locked(). $quietly: it may be that there is nothing left to put back.
     *
     * @throws BadRequestException|ConflictResourceException|\DreamFactory\Core\Exceptions\ForbiddenException
     */
    public function restore(array $restore, bool $quietly = false): void
    {
        $rules = AccessRules::stored();
        if (!$quietly || self::touched($rules, self::restored($restore, $rules, new Reach())) !== []) {
            $this->carryOut(['restore' => $restore], self::BLOCKED);
        }
    }

    /**
     * Refuses what restore() would refuse, before anything else is written with it.
     *
     * @throws BadRequestException|ConflictResourceException|\DreamFactory\Core\Exceptions\ForbiddenException
     */
    public static function mayRestore(array $restore): void
    {
        self::requireFor(self::plan(['restore' => $restore]), self::BLOCKED);
    }

    /** Whether `restore` would give somebody real values. */
    public static function restoreGives(AccessRules $rules, array $restore, Reach $reach, array $callers): bool
    {
        return self::gives($rules, self::restored($restore, $rules, $reach), $callers, [], true, $reach);
    }

    /** @throws ConflictResourceException|\DreamFactory\Core\Exceptions\ForbiddenException */
    private static function requireFor(array $plan, ?string $blocked): void
    {
        if ($plan['touched'] === []) {
            return;
        }
        if ($blocked !== null && $plan['gives'] && !Caller::current()->isSuperAdmin()) {
            Guard::requireSuperAdmin($blocked);
        }
        if ($plan['masks'] && !ScanHistory::firstScanDone()) {
            throw new ConflictResourceException(self::SCAN_FIRST_MESSAGE);
        }
    }

    /** @param string|null $blocked what to log when somebody may not; null: the right to do this was checked before */
    private function carryOut(array $payload, ?string $blocked): array
    {
        $plan = self::plan($payload);
        ['before' => $before, 'after' => $after, 'reach' => $reach, 'callers' => $callers, 'moved' => $moved, 'touched' => $touched] = $plan;
        if ($touched !== []) {
            self::requireFor($plan, $blocked);
            self::write($before, $after);
            self::log($before, $after, $moved, $reach, $callers);
        }
        if (FirstDefaults::answers($payload, $plan['changes'])) {
            FirstDefaults::answered();
        }

        // A role that was named and has no caller is no caller.
        return $this->state($after, $reach, array_values(array_filter($callers, static fn (array $c): bool => $c['kind'] !== self::ROLE))) + [
            'also_changed' => self::alsoChanged($plan),
            'previous' => $touched === [] ? null : [
                'changes' => array_map(static fn (array $m) => ['kind' => $m['caller']['kind'], 'id' => $m['caller']['id']] + $m['from'], $moved),
                'new_keys' => $before->mode === 'on' ? CallerPlan::MASKED : CallerPlan::REAL,
                'restore' => $touched,
                'version' => self::version($after),
            ],
        ];
    }

    /**
     * POST callers/preview with the body of a PATCH: what it would change, column by column, with the
     * calls it concerns (Callers\Preview). Nothing is stored.
     *
     * @throws BadRequestException|NotFoundException|ConflictResourceException
     */
    public function preview(array $payload): array
    {
        $plan = self::plan(self::checked($payload));

        $new = self::newKeysMoved($plan['before'], $plan['after'], $plan['reach']);
        $preview = new Preview($plan['reach'], $plan['callers'], new Gets($plan['before'], $plan['reach']), new Gets($plan['after'], $plan['reach']));
        $mask = fn (object $row, ?string $class, ?string $format = null): array => array_intersect_key($this->column($row, $class, CallerPlan::MASKED, false, $format), ['format' => 1, 'example' => 1]);

        return $preview->of($plan, $mask) + [
            'also_changed' => $preview->also(self::alsoChanged($plan), $mask),
            'scripts' => $plan['before']->mode !== $plan['after']->mode || isset($payload['new_keys']) || $new !== [] ? ScriptReads::find($plan['reach']) : null,
            'new_keys_columns' => $new,
            'new_keys' => ['now' => $plan['before']->mode === 'on' ? CallerPlan::MASKED : CallerPlan::REAL, 'then' => $plan['after']->mode === 'on' ? CallerPlan::MASKED : CallerPlan::REAL],
            'needs_super_admin' => $plan['gives'],
            'allowed' => (!$plan['gives'] || Caller::current()->isSuperAdmin()) && !Caller::current()->isAi(),
            'needs_scan' => $plan['masks'] && !ScanHistory::firstScanDone(),
            'version' => self::version($plan['before']),
        ];
    }

    /**
     * What a PATCH with this body would change, for a rehearsal (RehearsalHandler). Nothing is stored.
     *
     * @return array see plan()
     * @throws BadRequestException|NotFoundException|ConflictResourceException
     */
    public static function rehearsed(array $payload): array
    {
        return self::plan(self::checked($payload));
    }

    private static function checked(array $payload): array
    {
        if (!RoleEnforcement::storesCallers()) {
            throw new BadRequestException('Run the database migrations of this version first (php artisan migrate).');
        }
        if (is_array($payload['previous'] ?? null)) {
            $payload = $payload['previous'];
        }
        if (($payload['version'] ?? null) !== null && !is_string($payload['version'])) {
            throw new BadRequestException('version must be the string GET callers returned.');
        }

        return $payload;
    }

    /**
     * What a body changes, worked out and checked; nothing is stored.
     *
     * @return array{before:AccessRules,after:AccessRules,reach:Reach,callers:list<array>,changes:list<array>,moved:list<array>,touched:array,gives:bool,masks:bool}
     */
    private static function plan(array $payload): array
    {
        $before = AccessRules::stored();
        $version = $payload['version'] ?? null;
        if ($version !== null && !hash_equals(self::version($before), $version)) {
            throw new ConflictResourceException(self::STALE_MESSAGE);
        }
        $reach = new Reach();
        $callers = CallerList::all($reach);
        $restores = isset($payload['restore']);
        [$changes, $after, $callers] = $restores
            ? [[], self::restored($payload['restore'], $before, $reach), $callers]
            : self::planned($payload, $before, $callers, $reach);
        $moved = self::moved($before, $after, $callers, $reach);

        return [
            'before' => $before, 'after' => $after, 'reach' => $reach, 'callers' => $callers, 'changes' => $changes, 'moved' => $moved,
            'touched' => self::touched($before, $after),
            'gives' => self::gives($before, $after, $callers, $changes, $restores, $reach),
            'masks' => self::masksMore($before, $after, $moved),
        ];
    }

    /** @return list<array{kind:string,id:string,name:string,values:string,columns:list<array>}> callers nobody named who get something else now */
    private static function alsoChanged(array $plan): array
    {
        $named = array_map(static fn (array $c) => $c['caller']['kind'] . '|' . $c['caller']['id'], $plan['changes']);

        return array_values(array_map(
            static fn (array $m) => ['kind' => $m['caller']['kind'], 'id' => $m['caller']['id'], 'name' => $m['caller']['name'], 'values' => $m['to']['values'], 'columns' => $m['columns']],
            array_filter($plan['moved'], static fn (array $m) => !in_array($m['caller']['kind'] . '|' . $m['caller']['id'], $named, true))
        ));
    }

    /** @return array{0:list<array>,1:AccessRules,2:list<array>} the changes, what comes of them, and the callers with the roles named among them */
    private static function planned(array $payload, AccessRules $before, array $callers, Reach $reach): array
    {
        $newKeys = $payload['new_keys'] ?? null;
        if ($newKeys !== null && !in_array($newKeys, self::VALUES, true)) {
            throw new BadRequestException("Invalid new_keys. Use 'masked' or 'real'.");
        }
        $list = $payload['changes'] ?? [];
        if (!is_array($list) || !array_is_list($list)) {
            throw new BadRequestException('changes must be a list of {kind, id, values}.');
        }
        $everybody = $payload['column'] ?? null;
        if (!in_array($payload['defaults_answered'] ?? null, [null, true], true)) {
            throw new BadRequestException('defaults_answered can only be true.');
        }
        $newColumns = self::columnsOf($payload['new_keys_columns'] ?? [], $reach, 'new_keys_columns');
        if (is_array($everybody) && array_key_exists('new_keys', $everybody)) {
            if (!is_bool($everybody['new_keys'])) {
                throw new BadRequestException('new_keys of column must be true or false.');
            }
            if ($everybody['new_keys']) {
                $newColumns = self::columnsOf([$everybody], $reach) + $newColumns;
            }
        }
        if ($list === [] && $newKeys === null && $everybody === null && $newColumns === [] && !array_key_exists('defaults_answered', $payload)) {
            throw new BadRequestException('Nothing to change. Send changes, column, new_keys and/or new_keys_columns.');
        }
        $links = self::links($payload['links'] ?? null);
        $byId = [];
        foreach ($callers as $caller) {
            $byId[$caller['kind'] . '|' . $caller['id']] = $caller;
        }
        $changes = [];
        foreach ($list as $item) {
            if (is_array($item) && array_key_exists('who', $item)) {
                $caller = self::byWho($item['who'], $callers, $reach);
                $byId[$caller['kind'] . '|' . $caller['id']] ??= $callers[] = $caller;
                $item = ['kind' => $caller['kind'], 'id' => $caller['id']] + $item;
            }
            $kind = is_array($item) ? $item['kind'] ?? null : null;
            $id = is_array($item) ? $item['id'] ?? (in_array($kind, [CallerList::ADMINS, CallerList::AI_ADMIN], true) ? 'admins' : null) : null;
            if (!is_string($kind) || !in_array($kind, [...CallerList::KINDS, self::ROLE], true) || (!is_string($id) && !is_int($id))) {
                throw new BadRequestException('Each change needs a kind (' . implode(', ', CallerList::KINDS) . ') and the id GET callers returned.');
            }
            $caller = $byId["$kind|$id"] ?? throw new NotFoundException("There is no caller of the kind $kind with the id '$id'.");
            $columns = self::columnsOf($item['columns'] ?? [], $reach);
            if ($caller['subject']->admin && array_filter($columns, self::isOwnForm(...)) !== []) {
                throw new BadRequestException('Only roles and new keys can have a column held or in a format of their own.');
            }
            $values = $item['values'] ?? null;
            if (!in_array($values, self::VALUES, true) && ($values !== null || $columns === [])) {
                throw new BadRequestException("Invalid values for {$caller['name']}. Use 'masked' or 'real'.");
            }
            $partly = filter_var($item['except_restricted'] ?? false, FILTER_VALIDATE_BOOLEAN);
            if ($partly && ($caller['subject']->admin || $caller['subject']->ai)) {
                throw new BadRequestException('except_restricted is for keys and people only.');
            }
            $at = isset($item['who']) ? "who|{$item['who']}" : "$kind|$id";
            $change = ['caller' => $caller, 'values' => $values, 'except_restricted' => $partly, 'columns' => $columns, 'links' => self::links($item['links'] ?? null) ?? $links];
            if (isset($changes[$at])) { // sent in parts: what a later one says goes before, the rest of the earlier ones stays
                $change['columns'] += $changes[$at]['columns'];
                $change = $values === null ? array_intersect_key($changes[$at], ['values' => 1, 'except_restricted' => 1]) + $change : $change;
            }
            $changes[$at] = $change;
        }
        if ($everybody !== null) {
            $changes = self::forEverybody($everybody, $changes, $before, $callers, $reach, $links);
        }
        $changes = array_values($changes);
        if (!CallerColumns::stored() && ($newColumns !== [] || array_filter($changes, static fn (array $c) => $c['columns'] !== []) !== [])) {
            throw new BadRequestException('Run the database migrations of this version first (php artisan migrate).');
        }
        $whole = array_values(array_filter($changes, static fn (array $c) => $c['values'] !== null));
        $after = $whole === [] && $newKeys === null ? clone $before : CallerPlan::make($before, $callers, $whole, $newKeys);
        if ($changes !== [] && CallerColumns::stored()) {
            ColumnPlan::make($before, $after, $callers, $reach, $changes);
        }
        ColumnPlan::newKeys($after, $callers, $reach, $newColumns, $links);

        return [$changes, $after, $callers];
    }

    private static function isOwnForm(?string $values): bool
    {
        return $values === Gets::HELD || ($values !== null && str_starts_with($values, Gets::FORMAT));
    }

    /**
     * The caller a role is named by, or the role itself where nobody has it yet.
     *
     * @throws BadRequestException|NotFoundException
     */
    private static function byWho(mixed $who, array $callers, Reach $reach): array
    {
        $subject = is_string($who) ? Subject::fromKey($who) : null;
        if ($subject === null || $subject->isNobody()) {
            throw new BadRequestException('who must be role:<id>, role:<id>:ai, admins or admins:ai. For new keys, send new_keys_columns.');
        }
        foreach ($callers as $caller) {
            if ($caller['switch'] === $who) {
                return $caller;
            }
        }
        $name = $subject->roleId === null ? null : $reach->roleName($subject->roleId);
        if ($name === null) {
            throw new NotFoundException("There is no role for '$who'.");
        }

        return [
            'kind' => self::ROLE, 'id' => $who, 'name' => $subject->ai ? "AI with the role $name" : $name, 'role_id' => $subject->roleId, 'subject' => $subject, 'switch' => $who,
            'people' => [], 'active' => $reach->roleActive($subject->roleId), 'via' => null, 'key' => null, 'services' => null, 'app_id' => null, 'user_id' => null,
        ];
    }

    /** @throws BadRequestException */
    private static function links(mixed $links): ?string
    {
        if ($links !== null && !in_array($links, ColumnPlan::LINKS, true)) {
            throw new BadRequestException("Invalid links. Use 'masked', 'real' or 'keep'.");
        }

        return $links;
    }

    /**
     * @return array<string,?string> place => masked, held, format:<format>, real or null
     * @throws BadRequestException|NotFoundException
     */
    private static function columnsOf(mixed $columns, Reach $reach, string $name = 'columns'): array
    {
        if (!is_array($columns) || !array_is_list($columns)) {
            throw new BadRequestException($name . ' must be a list of {service, table, column, values}.');
        }
        if (count($columns) > self::MAX_COLUMNS) {
            throw new BadRequestException('Send up to ' . self::MAX_COLUMNS . ' columns of a caller at once.');
        }
        $out = [];
        foreach ($columns as $item) {
            [$place, $values] = self::columnOf($item, $reach);
            if (array_key_exists($place, $out) && $out[$place] !== $values) {
                throw new BadRequestException($reach->id($place) . " is in $name twice, with different values.");
            }
            $out[$place] = $values;
        }
        if (!CallerColumns::storesHeld() && array_filter($out, self::isOwnForm(...)) !== []) {
            throw new BadRequestException('Run the database migrations of this version first (php artisan migrate).');
        }
        $reach->load(array_map('strval', array_keys($out)));
        foreach ($out as $place => $values) {
            $row = $reach->column((string)$place) ?? throw new NotFoundException("Column '" . $reach->id((string)$place) . "' not found. Scan the service first.");
            if (in_array($values, [Gets::HELD, Gets::NOTHING], true) && $row->verdict === 'clear' && $row->source === 'admin') {
                throw self::refused('decided', $reach->id((string)$place) . ' is marked not personal: nothing waits for a decision there.');
            }
        }

        return $out;
    }

    /** @return array{0:string,1:?string} */
    private static function columnOf(mixed $item, Reach $reach): array
    {
        foreach (['service', 'table', 'column'] as $name) {
            if (!is_array($item) || !is_string($item[$name] ?? null) || $item[$name] === '') {
                throw new BadRequestException('Each column needs service, table, column and values.');
            }
        }
        $id = "{$item['service']}.{$item['table']}.{$item['column']}";
        if (!array_key_exists('values', $item) || !in_array($item['values'], [null, Gets::HELD, ...self::VALUES], true)) {
            throw new BadRequestException("Invalid values for $id. Use 'masked', 'held', 'real' or null.");
        }
        $values = $item['values'];
        $format = $item['format'] ?? null;
        if ($format !== null) {
            if (!is_string($format) || $values !== CallerPlan::MASKED) {
                throw new BadRequestException("Invalid format for $id. A format is a name such as year_month, and goes with values: masked.");
            }
            $values = Gets::FORMAT . $format;
        }
        $service = $reach->serviceId($item['service']);
        if ($service === null) {
            $text = "'{$item['service']}' is not a database service Data Masking covers.";
            throw self::isOwnForm($values) ? self::refused('not_covered', $text) : new NotFoundException($text);
        }

        return [CallerColumns::place($service, $item['table'], $item['column']), $values];
    }

    /** 400 with a code for programs. */
    private static function refused(string $code, string $message): BadRequestException
    {
        $error = new BadRequestException($message);
        $error->setContext(['code' => $code]);

        return $error;
    }

    /** One column for everybody who can read it and gets it otherwise; callers named in `changes` as they are sent there. */
    private static function forEverybody(mixed $item, array $changes, AccessRules $before, array $callers, Reach $reach, ?string $links): array
    {
        $place = (string)array_key_first(self::columnsOf([$item], $reach));
        $values = $item['values'];
        if ($values === Gets::HELD || isset($item['format'])) {
            throw new BadRequestException('A column can be held, or have a format of their own, for single roles and for new keys, not for everybody at once.');
        }
        [$service, $table] = CallerColumns::parts($place);
        $gets = new Gets($before, $reach);
        $named = array_map(static fn (array $c) => $c['caller']['switch'], $changes);
        foreach ($callers as $caller) {
            $who = $caller['subject'];
            if (in_array($caller['switch'], $named, true) || !$reach->mayRead($who, $service, $table)) {
                continue;
            }
            $concerned = $values === null ? isset($before->columns[$who->key()][$place]) : ($values === CallerPlan::REAL ? !$gets->column($who, $place) : $gets->anybody($who, $place));
            if ($concerned) {
                $changes[$caller['kind'] . '|' . $caller['id']] = ['caller' => $caller, 'values' => null, 'except_restricted' => false, 'columns' => [$place => $values], 'links' => $links];
            }
        }

        return $changes;
    }

    /** The settings of a `previous`, checked like any other input. */
    public static function restored(mixed $restore, AccessRules $before, Reach $reach): AccessRules
    {
        $bad = static fn () => new BadRequestException('restore must be what a PATCH of callers returned in previous.');
        if (!is_array($restore) || $restore === []) {
            throw $bad();
        }
        $after = clone $before;
        $after->columns = self::restoredColumns($restore['columns'] ?? [], $before, $reach) ?? throw $bad();
        foreach (self::RESTORED as $name => $allowed) {
            if (array_key_exists($name, $restore) && !in_array($restore[$name], $allowed, true)) {
                throw $bad();
            }
        }
        $after->mode = $restore['mode'] ?? $after->mode;
        $after->ai = $restore['ai'] ?? $after->ai;
        $after->adminsMode = $restore['admins_mode'] ?? $after->adminsMode;
        foreach (['admins_masked' => 'adminsMasked', 'ai_admins_masked' => 'aiAdminsMasked'] as $name => $property) {
            if (array_key_exists($name, $restore)) {
                $after->$property = is_bool($restore[$name]) ? $restore[$name] : throw $bad();
            }
        }
        $roles = $restore['roles'] ?? [];
        if (!is_array($roles)) {
            throw $bad();
        }
        foreach ($roles as $row) {
            $id = is_array($row) ? $row['role_id'] ?? null : null;
            if (!is_int($id) || $reach->roleName($id) === null || !in_array($row['scope'] ?? null, Access::SCOPES, true)
                || !in_array($row['scope_before'] ?? null, [null, ...Access::SCOPES], true)
                || array_filter(self::ROLE_FLAGS, static fn (string $flag) => !is_bool($row[$flag] ?? null)) !== []
                || ($row['enabled'] && $row['enforce'])) {
                throw $bad();
            }
            $after->roles[$id] = array_replace(AccessRules::NO_ROLE, array_intersect_key($row, AccessRules::NO_ROLE));
        }

        return $after;
    }

    /** @return array<string,array<string,array{gets:string,class:?string}>>|null null when it is not what touched() gave */
    private static function restoredColumns(mixed $rows, AccessRules $before, Reach $reach): ?array
    {
        if (!is_array($rows) || ($rows !== [] && !CallerColumns::stored())) {
            return null;
        }
        $columns = $before->columns;
        foreach ($rows as $row) {
            if (!is_array($row) || !is_string($row['who'] ?? null) || !is_int($row['service_id'] ?? null) || !is_string($row['table'] ?? null) || !is_string($row['column'] ?? null)
                || !in_array($row['gets'] ?? null, [null, CallerColumns::HELD, CallerColumns::GENERAL, ...self::VALUES], true) || (($row['class'] ?? null) !== null && !Catalog::has($row['class']))) {
                return null;
            }
            $format = $row['format'] ?? null;
            if ($format !== null && (!is_string($format) || strlen($format) > 16 || $row['gets'] !== ($format === CallerColumns::NOTHING ? CallerColumns::HELD : CallerPlan::MASKED))
                || (($format !== null || in_array($row['gets'] ?? null, [CallerColumns::HELD, CallerColumns::GENERAL], true)) && !CallerColumns::storesHeld())) {
                return null;
            }
            $who = Subject::fromKey($row['who']);
            $place = CallerColumns::place($row['service_id'], $row['table'], $row['column']);
            if ($who === null || (!$who->admin && !$who->isNobody() && $reach->roleName((int)$who->roleId) === null)) {
                return null;
            }
            if (($row['gets'] ?? null) === null || $reach->column($place) === null) {
                unset($columns[$row['who']][$place]); // a column that is gone has nothing to come back to
                continue;
            }
            $columns[$row['who']][$place] = CallerColumns::row($row['gets'], CallerColumns::covers($row['gets']) ? $row['class'] ?? null : null, $format);
        }

        return array_filter($columns);
    }

    /** The settings a change touches, with the values they had: what `restore` takes. */
    public static function touched(AccessRules $before, AccessRules $after): array
    {
        $out = array_diff_assoc(self::scalars($before), self::scalars($after));
        foreach ($after->roles as $id => $role) {
            $had = $before->role($id);
            if ($had != $role) {
                $out['roles'][] = ['role_id' => $id] + $had;
            }
        }
        foreach (array_keys($before->columns + $after->columns) as $who) {
            foreach (array_keys(($before->columns[$who] ?? []) + ($after->columns[$who] ?? [])) as $place) {
                $had = $before->columns[$who][$place] ?? null;
                if ($had != ($after->columns[$who][$place] ?? null)) {
                    [$service, $table, $column] = CallerColumns::parts((string)$place);
                    $out['columns'][] = ['who' => (string)$who, 'service_id' => $service, 'table' => $table, 'column' => $column, 'gets' => $had['gets'] ?? null, 'class' => $had['class'] ?? null]
                        + (isset($had['format']) ? ['format' => $had['format']] : []);
                }
            }
        }

        return $out;
    }

    private static function scalars(AccessRules $rules): array
    {
        return [
            'mode' => $rules->mode, 'ai' => $rules->ai, 'admins_mode' => $rules->adminsMode,
            'admins_masked' => $rules->adminsMasked, 'ai_admins_masked' => $rules->aiAdminsMasked,
        ];
    }

    /**
     * Callers who get something else than before, as a whole or for single columns. from and to: Gets::form().
     *
     * @return list<array{caller:array,from:array,to:array,whole:bool,columns:list<array{service:string,table:string,column:string,from:string,to:string}>}>
     */
    public static function moved(AccessRules $before, AccessRules $after, array $callers, Reach $reach): array
    {
        [$was, $is] = [new Gets($before, $reach), new Gets($after, $reach)];
        $out = [];
        foreach ($callers as $caller) {
            $who = $caller['subject'];
            $whole = CallerPlan::profile($before, $who) !== CallerPlan::profile($after, $who);
            $columns = [];
            $places = array_unique([...$was->places($who), ...$is->places($who)]);
            $reach->load($places);
            foreach ($places as $place) {
                [$service, $table] = CallerColumns::parts($place);
                $changes = Gets::changeOfForm($was, $is, $who, $place);
                if ($changes !== null && $reach->mayRead($who, $service, $table)) {
                    $columns[] = self::named($reach, $place) + ['from' => $changes[0], 'to' => $changes[1]];
                }
            }
            if ($whole || $columns !== []) {
                $out[] = ['caller' => $caller, 'from' => self::valuesOf($before, $who), 'to' => self::valuesOf($after, $who), 'whole' => $whole, 'columns' => $columns];
            }
        }

        return $out;
    }

    /** Whether somebody gets, or may later get, real values they do not have: for the super admin only. */
    private static function gives(AccessRules $before, AccessRules $after, array $callers, array $changes, bool $restores, ?Reach $reach): bool
    {
        if ($before->mode === 'on' && $after->mode !== 'on') {
            return true;
        }
        if (array_filter($changes, static fn (array $c) => $c['values'] === CallerPlan::REAL) !== []) {
            return true;
        }
        if ($restores && (self::storesMore($before, $after) || self::storesMoreColumns($before, $after))) {
            return true;
        }
        if ($reach !== null && (self::givesColumns($before, $after, $reach) || self::settlesReal($before, $after, $changes, $reach))) {
            return true;
        }
        $who = array_column($callers, 'subject', 'switch');
        foreach (array_keys($before->roles + $after->roles) as $id) {
            $who[] = Subject::role($id);
            $who[] = Subject::role($id, true);
        }
        foreach (array_keys($before->grants) as $id) {
            $who[] = Subject::admin($id);
            $who[] = Subject::admin($id, true);
        }
        $who[] = Subject::admin(0);
        $who[] = Subject::admin(0, true);
        [$was, $is] = [EffectiveValues::with($before), EffectiveValues::with($after)];
        foreach ($who as $subject) {
            foreach (Catalog::tiers() as $tier) {
                if ($is->getsReal($subject, $tier) && !$was->getsReal($subject, $tier)) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * Whether a column nobody has decided about is given to a role: it stays with the role when the column gets a kind.
     *
     * @param list<array{caller:array,columns:array<string,?string>}> $changes
     */
    public static function settlesReal(AccessRules $before, AccessRules $after, array $changes, Reach $reach): bool
    {
        foreach ($changes as $change) {
            $key = (string)$change['caller']['subject']->key();
            foreach ($change['columns'] as $place => $values) {
                $place = (string)$place;
                if ($values === CallerPlan::REAL && !$change['caller']['subject']->admin && ($after->columns[$key][$place]['gets'] ?? null) === CallerColumns::REAL
                    && ($before->columns[$key][$place]['gets'] ?? null) !== CallerColumns::REAL && $reach->isOpen($place)) {
                    return true;
                }
            }
        }

        return false;
    }

    /** Whether a single column is real for somebody who gets it masked now, in the tables they can read or not. */
    private static function givesColumns(AccessRules $before, AccessRules $after, Reach $reach): bool
    {
        [$was, $is] = [new Gets($before, $reach), new Gets($after, $reach)];
        foreach (array_keys($before->columns + $after->columns) as $key) {
            $human = Subject::fromKey((string)$key)?->behind();
            if ($human === null) {
                continue;
            }
            $places = array_map('strval', array_keys(($before->columns[$key] ?? []) + ($after->columns[$key] ?? [])));
            $reach->load($places);
            $all = $human->admin
                ? [Subject::admin(0), Subject::admin(0, true), ...array_map(Subject::admin(...), array_keys($before->grants))]
                : [$human, Subject::role($human->roleId, true)];
            foreach ($places as $place) {
                foreach ($all as $who) {
                    if ($is->column($who, $place) && !$was->column($who, $place)) {
                        return true;
                    }
                }
            }
        }

        return false;
    }

    /** Columns that have no effect in this mode but would have one in another. */
    private static function storesMoreColumns(AccessRules $before, AccessRules $after): bool
    {
        foreach (array_keys($before->columns + $after->columns) as $who) {
            foreach (array_keys(($before->columns[$who] ?? []) + ($after->columns[$who] ?? [])) as $place) {
                $had = $before->columns[$who][$place]['gets'] ?? null;
                $has = $after->columns[$who][$place]['gets'] ?? null;
                if ($had !== $has && ($has === CallerPlan::REAL || (CallerColumns::covers($had) && !CallerColumns::covers($has)))) {
                    return true;
                }
            }
        }

        return false;
    }

    /** Access that has no effect in this mode but would have one in mode On. */
    private static function storesMore(AccessRules $before, AccessRules $after): bool
    {
        [$was, $is] = [clone $before, clone $after];
        $was->mode = $is->mode = 'on';

        return self::gives($was, $is, [], [], false, null);
    }

    private static function masksMore(AccessRules $before, AccessRules $after, array $moved): bool
    {
        if ($after->mode === 'on' && $before->mode !== 'on') {
            return true;
        }

        return array_filter($moved, static fn (array $m) => ($m['whole'] && ($m['to']['values'] === CallerPlan::MASKED || $m['to']['except_restricted']))
            || array_diff(array_column($m['columns'], 'to'), [CallerPlan::REAL]) !== []) !== [];
    }

    public static function write(AccessRules $before, AccessRules $after): void
    {
        $label = mb_substr(Activity::byName() ?? Caller::current()->label(), 0, 255);
        try {
            self::store($before, $after, $label);
        } finally {
            // Written or not: nothing read while it was being written stays in use.
            Settings::flush();
            PolicyVersion::bump();
            Access::forget();
        }
    }

    private static function store(AccessRules $before, AccessRules $after, string $label): void
    {
        Retry::transaction(static function () use ($before, $after, $label): void {
            foreach ($after->roles as $id => $role) {
                if ($role == $before->role($id)) {
                    continue;
                }
                $values = [
                    'enabled' => $role['enabled'], 'scope' => $role['scope'], 'updated_by' => $label, 'updated_at' => now(),
                    RoleEnforcement::COLUMN => $role['enforce'],
                    RoleEnforcement::AI_COLUMN => $role['enforce_ai'],
                    RoleEnforcement::ALWAYS_COLUMN => $role['apply_always'],
                    RoleEnforcement::TURN_ON_COLUMN => $role['set_by_turn_on'],
                    RoleEnforcement::BEFORE_COLUMN => $role['scope_before'],
                ];
                if (DB::table(Tables::ROLE_ACCESS)->where('role_id', $id)->exists()) {
                    DB::table(Tables::ROLE_ACCESS)->where('role_id', $id)->update($values);
                } else {
                    DB::table(Tables::ROLE_ACCESS)->insert($values + ['role_id' => $id]);
                }
            }
            CallerColumns::store($before->columns, $after->columns, $label);
            $keys = ['mode' => Settings::MODE, 'ai' => Settings::AI, 'admins_mode' => Settings::ADMINS_MODE, 'admins_masked' => Settings::ADMINS_MASKED, 'ai_admins_masked' => Settings::AI_ADMINS_MASKED];
            foreach (array_diff_assoc(self::scalars($after), self::scalars($before)) as $name => $value) {
                Settings::set($keys[$name], $value);
            }
        });
    }

    private static function log(AccessRules $before, AccessRules $after, array $moved, Reach $reach, array $callers): void
    {
        $undo = Undo::note(Undo::ofRules($before, $after));
        if (($before->mode === 'on') !== ($after->mode === 'on')) {
            Activity::log('mode', 'New keys get ' . ($after->mode === 'on' ? 'masked' : 'real') . ' values', null, ['from' => $before->mode, 'to' => $after->mode] + $undo->meta());
        } elseif ($before->mode !== $after->mode) {
            Activity::log('mode', 'Masking set to ' . ucfirst($after->mode), null, $undo->meta());
        }
        $is = new Gets($after, $reach);
        foreach ($moved as $m) {
            $caller = $m['caller'];
            $gets = $caller['kind'] === CallerList::ADMINS ? 'get' : 'gets';
            $about = ['kind' => $caller['kind'], 'id' => $caller['id']];
            if ($m['whole']) {
                $but = array_map($reach->id(...), array_values(array_filter(
                    $is->exceptions($caller['subject']),
                    static fn (string $place): bool => $is->form($caller['subject'], $place) !== $m['to']['values']
                )));
                Activity::log('access', "{$caller['name']} now $gets {$m['to']['values']} values" . ($m['to']['except_restricted'] ? ', restricted classes masked' : '')
                    . ($but === [] ? '' : ', except ' . self::names($but)), null, $about + ['values' => $m['to']['values']] + ($but === [] ? [] : ['except' => array_slice($but, 0, self::MAX_NAMED)]) + $undo->meta());
                continue;
            }
            foreach (self::forms(array_column($m['columns'], 'to')) as $values) {
                $ids = array_map(static fn (array $c) => "{$c['service']}.{$c['table']}.{$c['column']}", array_values(array_filter($m['columns'], static fn (array $c) => $c['to'] === $values)));
                if ($ids !== []) {
                    Activity::log('access', "{$caller['name']} now $gets " . self::names($ids) . ' ' . self::said($values), count($ids) === 1 ? $ids[0] : null,
                        $about + ['values' => $values, 'count' => count($ids), 'columns' => array_slice($ids, 0, self::MAX_NAMED)] + $undo->meta());
                }
            }
        }
        $settled = self::settled($before, $after, $callers, $reach);
        foreach ($settled as $one) {
            foreach ([Gets::REAL => ' as stored, decided for this caller only', self::UNDECIDED => ' as stored until somebody decides'] as $to => $said) {
                $ids = array_map(static fn (array $c): string => "{$c['service']}.{$c['table']}.{$c['column']}", array_values(array_filter($one['columns'], static fn (array $c): bool => $c['to'] === $to)));
                if ($ids !== []) {
                    Activity::log('access', "{$one['caller']['name']} gets " . self::names($ids) . $said, count($ids) === 1 ? $ids[0] : null,
                        ['kind' => $one['caller']['kind'], 'id' => $one['caller']['id'], 'values' => $to, 'count' => count($ids), 'columns' => array_slice($ids, 0, self::MAX_NAMED)] + $undo->meta());
                }
            }
        }
        $new = self::newKeysMoved($before, $after, $reach);
        foreach (self::forms(array_column($new, 'then')) as $values) {
            $ids = array_column(array_filter($new, static fn (array $c): bool => $c['then'] === $values), 'id');
            if ($ids !== []) {
                Activity::log('access', Sentences::NEW_KEYS . ' now get ' . self::names($ids) . ' ' . self::said($values), count($ids) === 1 ? $ids[0] : null,
                    ['kind' => 'new_keys', 'values' => $values, 'count' => count($ids), 'columns' => array_slice($ids, 0, self::MAX_NAMED)] + $undo->meta());
            }
        }
        if ($moved === [] && $settled === [] && $new === [] && $before->mode === $after->mode) {
            Activity::log('access', 'Changed who gets masked values', null, $undo->meta());
        }
    }

    /** @param list<string> $forms @return list<string> each once, masked and real first */
    private static function forms(array $forms): array
    {
        return array_values(array_unique([...self::VALUES, ...$forms]));
    }

    /** A word of Gets::form() at the end of a sentence. */
    public static function said(string $form): string
    {
        return match (true) {
            $form === Gets::HELD => 'held until somebody decides',
            $form === Gets::NOTHING => 'not at all',
            str_starts_with($form, Gets::FORMAT) => 'masked as ' . mb_strtolower(Catalog::formatLabel(substr($form, strlen(Gets::FORMAT)))),
            default => $form,
        };
    }

    /**
     * Single columns new keys and scripts get otherwise than before. A change of `new_keys` itself is not among them.
     * now and then: Gets::form().
     *
     * @return list<array{id:string,service:string,table:string,column:string,now:string,then:string}>
     */
    public static function newKeysMoved(AccessRules $before, AccessRules $after, Reach $reach): array
    {
        $who = Subject::role(null);
        [$was, $is] = [new Gets($before, $reach), new Gets($after, $reach)];
        $out = [];
        foreach (array_map('strval', array_keys(($before->columns[Subject::NEW_KEYS] ?? []) + ($after->columns[Subject::NEW_KEYS] ?? []))) as $place) {
            $reach->load([$place]);
            if ($reach->column($place) !== null && ($now = $was->form($who, $place)) !== ($then = $is->form($who, $place))) {
                $out[] = ['id' => $reach->id($place)] + self::named($reach, $place) + ['now' => $now, 'then' => $then];
            }
        }

        return $out;
    }

    /** @param list<string> $names */
    public static function names(array $names): string
    {
        return count($names) > 3 ? implode(', ', array_slice($names, 0, 2)) . ' and ' . (count($names) - 2) . ' more' : implode(count($names) === 2 ? ' and ' : ', ', $names);
    }
}
