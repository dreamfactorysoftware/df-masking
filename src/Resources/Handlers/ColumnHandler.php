<?php

namespace DreamFactory\Core\Masking\Resources\Handlers;

use DreamFactory\Core\Exceptions\BadRequestException;
use DreamFactory\Core\Exceptions\NotFoundException;
use DreamFactory\Core\Masking\Callers\Counts;
use DreamFactory\Core\Masking\Callers\LaterColumns;
use DreamFactory\Core\Masking\Masking\Masker;
use DreamFactory\Core\Masking\Scanner\Rules;
use DreamFactory\Core\Masking\Scanner\ScanVerdict;
use DreamFactory\Core\Masking\Support\Activity;
use DreamFactory\Core\Masking\Support\Caller;
use DreamFactory\Core\Masking\Support\CallerColumns;
use DreamFactory\Core\Masking\Support\Catalog;
use DreamFactory\Core\Masking\Support\ColumnFormats;
use DreamFactory\Core\Masking\Support\ColumnGroups;
use DreamFactory\Core\Masking\Support\Coverage;
use DreamFactory\Core\Masking\Support\JsonType;
use DreamFactory\Core\Masking\Support\LinkedColumns;
use DreamFactory\Core\Masking\Support\MadeUpData;
use DreamFactory\Core\Masking\Support\PolicyVersion;
use DreamFactory\Core\Masking\Support\ReasonNeeded;
use DreamFactory\Core\Masking\Support\Retry;
use DreamFactory\Core\Masking\Support\ScanHistory;
use DreamFactory\Core\Masking\Support\Sentences;
use DreamFactory\Core\Masking\Support\Subject;
use DreamFactory\Core\Masking\Support\Suggestions;
use DreamFactory\Core\Masking\Support\Tables;
use DreamFactory\Core\Masking\Support\Time;
use DreamFactory\Core\Masking\Support\Undo;
use DreamFactory\Core\Masking\Support\UndoNote;
use DreamFactory\Core\Masking\Support\Why;
use Illuminate\Support\Facades\DB;

/**
 * GET system/data_masking/table, GET system/data_masking/column,
 * PATCH system/data_masking/column/{service.table.column} (or PATCH column {id, class}),
 * with {undecided: true} to take a decision back, or PATCH column {ids, class} for many.
 *
 * Responses are built from dm_column (verdicts, evidence, masked examples) and the current
 * mask formats. Nothing here ever reads customer data.
 */
final class ColumnHandler
{
    private const MASKER = 'DreamFactory\\Core\\Masking\\Masking\\Masker';

    private const COLUMNS = [
        'id', 'service_id', 'table_name', 'column_name', 'db_type', 'verdict', 'class', 'tier', 'score',
        'source', 'evidence', 'examples', 'decided_by_id', 'decided_by', 'decided_at', 'ordinal',
        'detected_class', 'detected_score',
    ];

    private const REASON_LENGTH = 200;

    /** Columns of one PATCH {ids}. */
    private const MANY = 500;
    /** Room for their ids in the activity row. */
    private const MANY_META_BYTES = 40000;

    /** @var object|null|false lazily built Masker (false = unavailable) */
    private $masker = null;

    /** @var array<string,true>|null tables with health data, read once per answer */
    private ?array $healthTables = null;

    /** Who gets what, read once per answer. */
    private ?Counts $counts = null;

    /** @var array<int,LinkedColumns> by service, read once per answer */
    private array $linked = [];
    /** @var array<int,Suggestions> by service, read once per answer */
    private array $suggestions = [];
    /** @var array<string,object>|null formats chosen for classes, by class, read once per answer */
    private ?array $chosen = null;
    /** @var list<array{who:string,place:string}> holds a decision ended, for the activity log */
    private array $ended = [];
    /** @var array{0:list<string>,1:list<string>} columns decisions made personal, and those that are not any more */
    private array $turned = [[], []];
    /** Whether the answer is about few columns: only then it lists what is linked to them. */
    private bool $listsLinked = false;

    public function tables(): array
    {
        $services = Coverage::covered();
        $byService = [];
        foreach ($services as $s) {
            $byService[$s['id']] = [];
        }
        if ($byService !== []) {
            try {
                $rows = DB::table(Tables::COLUMN)
                    ->whereIn('service_id', array_keys($byService))
                    ->orderBy('service_id')
                    ->orderBy('table_name')
                    ->orderByRaw('CASE WHEN ordinal IS NULL THEN 1 ELSE 0 END')
                    ->orderBy('ordinal')
                    ->orderBy('id')
                    ->get(['service_id', 'table_name', 'column_name', 'verdict', 'tier']);
            } catch (\Throwable $e) {
                $rows = [];
            }
            foreach ($rows as $row) {
                $sid = (int)$row->service_id;
                $table = (string)$row->table_name;
                if (!isset($byService[$sid][$table])) {
                    $byService[$sid][$table] = [
                        'name' => $table,
                        'rows' => null,
                        'columns' => ['masked' => 0, 'review' => 0, 'clear' => 0],
                        'strip' => [],
                    ];
                }
                $verdict = self::verdict($row->verdict);
                $tier = $verdict === 'clear' ? null : (Catalog::isTier($row->tier) ? $row->tier : null);
                $byService[$sid][$table]['columns'][$verdict]++;
                $byService[$sid][$table]['strip'][] = [
                    'column' => (string)$row->column_name,
                    'mark' => match ($verdict) {
                        'review' => 'review',
                        'clear' => 'clear',
                        default => $tier ?? Catalog::TIER_RESTRICTED,
                    },
                    'tier' => $tier,
                ];
            }
        }

        $history = ScanHistory::services(array_keys($byService));
        $out = [];
        foreach ($services as $s) {
            $tables = array_values($byService[$s['id']]);
            usort($tables, fn ($a, $b) => strnatcasecmp($a['name'], $b['name']));
            $out[] = [
                'service' => $s['name'],
                'label' => $s['label'],
                // Tells a scanned empty database (tables: [], scanned_at set) from one never scanned.
                // A scan that could not read the service does not advance it.
                'scanned_at' => Time::iso($history[$s['id']]['scanned_at'] ?? null),
                // Why the latest scan of this service failed (value-free), null when it did not.
                'scan_error' => $history[$s['id']]['scan_error'] ?? null,
                // The scan history could not be read: scanned_at / scan_error are unknown, not "never".
                'scan_unknown' => (bool)($history[$s['id']]['unknown'] ?? false),
                'tables' => $tables,
            ];
        }

        return ['resource' => $out];
    }

    /** @throws NotFoundException|BadRequestException */
    public function columns(?string $service, ?string $table): array
    {
        $query = DB::table(Tables::COLUMN);
        $names = [];
        if ($service !== null && $service !== '') {
            $info = self::coveredService($service);
            $query->where('service_id', $info['id']);
            $names[$info['id']] = $info['name'];
        } else {
            foreach (Coverage::covered() as $s) {
                $names[$s['id']] = $s['name'];
            }
            if ($names === []) {
                return ['resource' => []];
            }
            $query->whereIn('service_id', array_keys($names));
        }
        if ($table !== null && $table !== '') {
            $query->where('table_name', $table);
        }

        $rows = $query
            ->orderBy('service_id')
            ->orderBy('table_name')
            ->orderByRaw('CASE WHEN ordinal IS NULL THEN 1 ELSE 0 END')
            ->orderBy('ordinal')
            ->orderBy('id')
            ->get(self::fields());

        $this->listsLinked = $table !== null && $table !== '';
        $out = [];
        foreach ($rows as $row) {
            if ($table !== null && $table !== '' && (string)$row->table_name !== $table) {
                continue; // exact table names (a case-insensitive collation also matches "Clients" for "clients")
            }
            $out[] = $this->wire($row, $names[(int)$row->service_id] ?? '');
        }

        return ['resource' => $out];
    }

    /**
     * PATCH column/{id} {class: string|null, reason?: string|null}, or {undecided: true}.
     *
     * A reason goes with "not personal" only. Left out, the one on record stays as long as the
     * decision does; null or '' removes it.
     *
     * @throws BadRequestException|NotFoundException|\DreamFactory\Core\Exceptions\ForbiddenException
     */
    public function decide(string $id, array $payload): array
    {
        $id = trim($id);
        Guard::denyAi('Blocked an attempt to change a column decision', $id);

        if (array_key_exists('undecided', $payload)) {
            return $this->undecide($id, $payload);
        }
        if (array_key_exists('format', $payload) || filter_var($payload['linked'] ?? false, FILTER_VALIDATE_BOOLEAN)) {
            $this->decideTogether([$id], $payload);
            [$row, $serviceName] = $this->find($id);

            return $this->reread((int)$row->id, $serviceName);
        }
        $decision = self::decision($payload, $id);
        [$row, $serviceName] = $this->find($id);
        $undo = Undo::before([(int)$row->id], $decision['class'] === null);
        [$text, $follows] = Retry::transaction(function () use ($row, $decision): array {
            $this->ended = [];
            $this->turned = [[], []];

            return [$this->store($row, $decision), LaterColumns::follow(...$this->turned)];
        });
        if ($text !== null) {
            if ($decision['class'] === null) {
                array_push($this->ended, ...CallerColumns::withoutNeed((int)$row->service_id));
            }
            PolicyVersion::bump();
            $note = $undo?->after();
            $reason = $decision['class'] === null ? $this->reasonOf((int)$row->id) : null;
            Activity::log(
                'decision',
                $reason === null ? $text : $text . ': ' . $reason,
                ColumnId::format($serviceName, (string)$row->table_name, (string)$row->column_name),
                ['from' => $row->class, 'to' => $decision['class']] + ($reason === null ? [] : ['reason' => $reason])
                    + LaterColumns::meta($follows, $this->turned[1]) + ($note?->meta() ?? [])
            );
            $this->logEnded($note, $decision['class'] !== null);
            LaterColumns::tell($follows);
        }

        return $this->reread((int)$row->id, $serviceName);
    }

    /**
     * PATCH column {ids: [...], class?: string|null, format?, linked?, reason?, made_by?}: the same decision for
     * many columns, for all of them or (when one cannot be found) for none. Activity has one row
     * for it; who decided, when and why is on every column as with a single decision. `made_by`: 'sample_data' records
     * a decision that comes with made-up records as theirs; it counts for the columns of such a database alone.
     *
     * @return array{resource:list<array>}
     * @throws BadRequestException|NotFoundException|\DreamFactory\Core\Exceptions\ForbiddenException
     */
    public function decideMany(array $payload): array
    {
        $ids = $payload['ids'];
        if (!is_array($ids) || !array_is_list($ids) || $ids === [] || array_filter($ids, static fn ($id) => !is_string($id) || trim($id) === '') !== []) {
            throw new BadRequestException('ids must be a list of column ids (service.table.column).');
        }
        if (array_key_exists('id', $payload) || array_key_exists('undecided', $payload)) {
            throw new BadRequestException('With ids, send class, format, linked and reason only.');
        }
        $ids = array_values(array_unique(array_map('trim', $ids)));
        if (count($ids) > self::MANY) {
            throw new BadRequestException('Send up to ' . self::MANY . ' column ids at once.');
        }
        Guard::denyAi('Blocked an attempt to change a column decision');
        if (($payload['made_by'] ?? null) === 'sample_data' && MadeUpData::areIn($ids)) {
            Guard::requireSysAdmin('Blocked an attempt to change a column decision', Guard::SYS_ADMIN_MESSAGE);
            $found = Activity::by(MadeUpData::BY, fn (): array => $this->decideTogether($ids, $payload), Caller::current()->userId());
        } else {
            $found = $this->decideTogether($ids, $payload);
        }

        $rows = [];
        foreach (array_chunk(array_keys($found), 200) as $chunk) {
            foreach (DB::table(Tables::COLUMN)->whereIn('id', $chunk)->get(self::fields()) as $row) {
                $rows[(int)$row->id] = $this->wire($row, $found[(int)$row->id]);
            }
        }

        return ['resource' => array_values(array_intersect_key(array_replace($found, $rows), $rows))];
    }

    /**
     * The same decision for columns, in the name of somebody without a session. Who calls this has checked that they
     * may; a transaction may be around it.
     *
     * @param list<string> $ids
     * @throws BadRequestException|NotFoundException
     */
    public function apply(array $ids, ?string $class, ?string $reason, string $byName): void
    {
        Activity::by($byName, fn (): array => $this->decideTogether($ids, ['class' => $class] + ($reason === null ? [] : ['reason' => $reason])));
    }

    /**
     * The same decision, format or both for these columns, and with `linked` for the keys linked to
     * them; all or none.
     *
     * @param list<string> $ids
     * @return array<int,string> dm_column id => service name
     * @throws BadRequestException|NotFoundException|\DreamFactory\Core\Exceptions\ForbiddenException
     */
    private function decideTogether(array $ids, array $payload): array
    {
        $linked = filter_var($payload['linked'] ?? false, FILTER_VALIDATE_BOOLEAN, FILTER_NULL_ON_FAILURE);
        if ($linked === null) {
            throw new BadRequestException('Invalid linked flag; use true or false.');
        }
        $setsFormat = array_key_exists('format', $payload);
        $format = $payload['format'] ?? null;
        if ($format !== null && !is_string($format)) {
            throw new BadRequestException('format must be the name of a format, or null for the one of the class.');
        }
        $decision = $setsFormat && !array_key_exists('class', $payload) ? null : self::decision($payload);
        if ($setsFormat && $decision !== null && $decision['class'] === null) {
            throw new BadRequestException('A format goes with a masked column, not with class null.');
        }
        if ($setsFormat) {
            Guard::requireSysAdmin('Blocked an attempt to change the format of a column', Guard::FORMAT_MESSAGE, $ids[0]);
            if (!ColumnFormats::stored()) {
                throw new BadRequestException('Formats of single columns cannot be stored yet. Run: php artisan migrate');
            }
        }

        $undo = null;
        $this->ended = [];
        [$found, $changed, $formatted, $follows] = Retry::transaction(function () use ($ids, $decision, $linked, $setsFormat, $format, &$undo): array {
            $this->turned = [[], []];
            $rows = [];
            foreach ($ids as $id) {
                [$row, $serviceName] = $this->find($id);
                $rows[(int)$row->id] = [$row, $serviceName];
            }
            if ($linked) {
                $rows = $this->withLinked($rows);
            }
            $undo = Undo::before(array_keys($rows), $decision !== null && $decision['class'] === null);
            $changed = [];
            $formatted = [];
            foreach ($rows as [$row, $serviceName]) {
                $id = ColumnId::format($serviceName, (string)$row->table_name, (string)$row->column_name);
                if ($decision !== null && $this->store($row, $decision) !== null) {
                    $changed[] = $id;
                }
                if ($setsFormat && $this->storeFormat($row, $decision['class'] ?? null, $format, $id)) {
                    $formatted[] = $id;
                }
            }

            return [array_map(static fn (array $r) => $r[1], $rows), $changed, $formatted, LaterColumns::follow(...$this->turned)];
        });
        if ($changed !== [] || $formatted !== []) {
            if ($changed !== [] && $decision['class'] === null) {
                foreach (array_unique(array_map(static fn (string $id): string => (string)ColumnId::candidates($id)[0]['service'], $changed)) as $name) {
                    array_push($this->ended, ...CallerColumns::withoutNeed((int)self::coveredService($name)['id']));
                }
            }
            PolicyVersion::bump();
            $this->linked = [];
            $this->suggestions = [];
            $this->counts = null;
        }
        $note = $changed === [] && $formatted === [] ? null : $undo?->after();
        if ($changed !== []) {
            $text = $decision['class'] === null
                ? 'Marked ' . self::count($changed) . ' not personal'
                : 'Set the class of ' . self::count($changed) . ' to ' . Catalog::label($decision['class']);
            Activity::log(
                'decision',
                $decision['reason'] === null ? $text : $text . ': ' . $decision['reason'],
                count($changed) === 1 ? $changed[0] : null,
                ['to' => $decision['class'], 'count' => count($changed), 'columns' => self::listed($changed)]
                    + ($decision['reason'] === null ? [] : ['reason' => $decision['reason']]) + LaterColumns::meta($follows, $this->turned[1]) + ($note?->meta() ?? [])
            );
        }
        $this->logEnded($note, $decision !== null && $decision['class'] !== null);
        if ($formatted !== []) {
            Activity::log(
                'decision',
                ucfirst(self::count($formatted)) . ' now masked as ' . ($format === null ? 'its class says' : mb_strtolower(Catalog::formatLabel($format))),
                count($formatted) === 1 ? $formatted[0] : null,
                ['format' => $format, 'count' => count($formatted), 'columns' => self::listed($formatted)] + ($note?->meta() ?? [])
            );
        }
        LaterColumns::tell($follows);

        return $found;
    }

    /** @param array<int,array{0:object,1:string}> $rows */
    private function withLinked(array $rows): array
    {
        $groups = new LinkedColumns(array_map(static fn (array $r) => (int)$r[0]->service_id, array_values($rows)));
        $more = [];
        foreach ($rows as $id => [, $serviceName]) {
            foreach ($groups->keysWith($id) as $other) {
                $more[(int)$other->id] = $serviceName;
            }
        }
        foreach (array_chunk(array_keys(array_diff_key($more, $rows)), 200) as $chunk) {
            foreach (DB::table(Tables::COLUMN)->whereIn('id', $chunk)->get(self::fields()) as $row) {
                $rows[(int)$row->id] = [$row, $more[(int)$row->id]];
            }
        }

        return $rows;
    }

    /** @throws BadRequestException */
    private function storeFormat(object $row, ?string $class, ?string $format, string $id): bool
    {
        $class ??= self::verdict($row->verdict) === 'clear' ? null : $row->class;
        if ($class === null || !Catalog::has($class)) {
            throw new BadRequestException("$id is not masked by a class. Send class with the format.");
        }
        $allowed = ColumnFormats::allowed($class, (string)$row->column_name, $row->db_type, $row->{ColumnFormats::KEY_KIND});
        if ($format !== null && !in_array($format, $allowed, true)) {
            throw new BadRequestException("$id can be masked as: " . implode(', ', $allowed) . '.');
        }
        if ($row->{ColumnFormats::COLUMN} === $format) {
            return false;
        }
        DB::table(Tables::COLUMN)->where('id', $row->id)->update(ColumnFormats::set($format) + ['updated_at' => now()]);

        return true;
    }

    private static function count(array $ids): string
    {
        return count($ids) === 1 ? '1 column' : count($ids) . ' columns';
    }

    /** @return list<string> as many as fit into an activity row */
    public static function listed(array $ids): array
    {
        $listed = [];
        $bytes = 0;
        foreach ($ids as $id) {
            if (($bytes += strlen($id) + 3) > self::MANY_META_BYTES) {
                break;
            }
            $listed[] = $id;
        }

        return $listed;
    }

    /**
     * The validated decision of a PATCH body.
     *
     * @return array{class:?string,reason:?string,reason_sent:bool}
     * @throws BadRequestException|\DreamFactory\Core\Exceptions\ForbiddenException
     */
    private static function decision(array $payload, ?string $id = null): array
    {
        if (!array_key_exists('class', $payload)) {
            throw new BadRequestException('Send class: a class id to mask the column, or null to mark it not personal.');
        }
        $class = $payload['class'];
        if ($class !== null && (!is_string($class) || !Catalog::has($class))) {
            throw new BadRequestException('Unknown class. Use one of: ' . implode(', ', Catalog::ids()) . ', or null.');
        }
        $reasonSent = array_key_exists('reason', $payload);
        $reason = self::reason($payload['reason'] ?? null);
        if ($reason !== null && $class !== null) {
            throw new BadRequestException('A reason goes with a column marked not personal (class null).');
        }
        if ($reason !== null && !ScanVerdict::stored()) {
            throw new BadRequestException('Reasons cannot be stored yet. Run: php artisan migrate');
        }
        if ($class === null && Activity::byName() === null) { // apply(): checked before
            Guard::requireSysAdmin('Blocked an attempt to mark a column not personal', Guard::SYS_ADMIN_MESSAGE, $id);
        }

        return ['class' => $class, 'reason' => $reason, 'reason_sent' => $reasonSent];
    }

    /**
     * Stores a decision about one column.
     *
     * @param array{class:?string,reason:?string,reason_sent:bool} $decision
     * @return string|null what changed, for the activity log; null when nothing did
     */
    private function store(object $row, array $decision): ?string
    {
        ['class' => $class, 'reason' => $reason, 'reason_sent' => $reasonSent] = $decision;
        $verdict = $class === null ? 'clear' : 'masked';
        $previous = self::verdict($row->verdict);
        $unchanged = $row->source === 'admin' && $previous === $verdict && $row->class === $class;
        $reasonBefore = $row->{ScanVerdict::REASON} ?? null;
        $reason = $unchanged && !$reasonSent ? $reasonBefore : $reason;
        if ($unchanged && $reason === $reasonBefore) {
            return null;
        }
        $caller = Caller::current();
        $deciderId = Activity::byName() === null ? $caller->userId() : null; // apply(): somebody without an account
        $set = [
            'decided_by_id' => $deciderId,
            'decided_by' => mb_substr(Activity::byName() ?? $caller->label(), 0, 255),
            'updated_at' => now(),
        ];
        // The same person explaining a decision keeps its date; somebody else decides anew.
        if (!$unchanged || (int)$row->decided_by_id !== (int)$deciderId || Activity::byName() !== null) {
            $set['decided_at'] = now();
        }
        if (!$unchanged) {
            $set += [
                'verdict' => $verdict,
                'class' => $class,
                'tier' => $class === null ? null : Catalog::tierOf($class),
                'source' => 'admin',
            ];
        }
        if (ScanVerdict::stored()) {
            $set[ScanVerdict::REASON] = $reason;
            if ($row->source !== 'admin') {
                $set[ScanVerdict::COLUMN] = ScanVerdict::snapshot((array)$row);
            }
        }
        DB::table(Tables::COLUMN)->where('id', $row->id)->update($set);
        $this->healthTables = null;
        $this->linked = [];
        $this->suggestions = [];
        $this->counts = null;

        if ($class !== null && $previous !== 'masked') {
            array_push($this->ended, ...CallerColumns::holdsOn((int)$row->service_id, (string)$row->table_name, (string)$row->column_name));
        }
        if (($previous === 'clear') !== ($verdict === 'clear')) {
            $this->turned[$verdict === 'clear' ? 1 : 0][] = CallerColumns::place((int)$row->service_id, (string)$row->table_name, (string)$row->column_name);
        }

        return match (true) {
            $unchanged => $reason === null ? 'Removed the reason for not personal' : 'Gave a reason for not personal',
            $class === null => 'Marked not personal',
            $previous !== 'clear' && $row->class === $class => 'Kept masked as ' . Catalog::label($class),
            default => 'Set class to ' . Catalog::label($class),
        };
    }

    /** Says for whom a hold ended, one entry for the columns held for the same. $settled: they have a kind now. */
    private function logEnded(?UndoNote $note, bool $settled): void
    {
        $services = [];
        $byPlace = [];
        foreach ($this->ended as $one) {
            $byPlace[$one['place']][] = $one['who'];
        }
        $alike = [];
        foreach ($byPlace as $place => $who) {
            [$service, $table, $column] = CallerColumns::parts((string)$place);
            $key = implode(',', $who);
            $alike[$key]['who'] = $who;
            $alike[$key]['ids'][] = ColumnId::format($services[$service] ??= (string)DB::table('service')->where('id', $service)->value('name'), $table, $column);
        }
        $this->ended = [];
        $roles = $alike === [] ? [] : DB::table('role')->pluck('name', 'id')->all();
        foreach ($alike as ['who' => $who, 'ids' => $ids]) {
            $names = array_map(static function (string $key) use ($roles): string {
                $subject = Subject::fromKey($key);
                $name = $subject?->roleId === null ? Sentences::NEW_KEYS : (string)($roles[$subject->roleId] ?? $key);

                return $subject?->ai ? "AI with the role $name" : $name;
            }, $who);
            $one = count($ids) === 1;
            Activity::log('access', ($one ? "$ids[0] is" : count($ids) . ' columns are') . ' not held any more for ' . implode(', ', $names)
                . ($settled ? ': masked by kind now' : ': not personal'), $one ? $ids[0] : null,
                ['who' => $who, 'values' => $settled ? 'masked' : 'real', 'count' => count($ids), 'columns' => self::listed($ids)] + ($note?->meta() ?? []));
        }
    }

    private function reasonOf(int $rowId): ?string
    {
        return ScanVerdict::stored() ? DB::table(Tables::COLUMN)->where('id', $rowId)->value(ScanVerdict::REASON) : null;
    }

    /**
     * Takes a person's decision back: the column is again what the scan says it is. A column
     * nobody decided about stays as it is.
     *
     * @throws BadRequestException|NotFoundException|\DreamFactory\Core\Exceptions\ForbiddenException
     */
    private function undecide(string $id, array $payload): array
    {
        if ($payload['undecided'] !== true || array_key_exists('class', $payload) || array_key_exists('reason', $payload)) {
            throw new BadRequestException('Send undecided: true on its own to take a decision back.');
        }
        // It can end masking a person asked for, so it needs what "not personal" needs.
        Guard::requireSysAdmin('Blocked an attempt to take back a column decision', Guard::UNDECIDE_MESSAGE, $id);

        [$row, $serviceName] = $this->find($id);
        if ($row->source === 'admin') {
            $restored = ScanVerdict::restore($row, Rules::load());
            $set = $restored + [
                'decided_by_id' => null,
                'decided_by' => null,
                'decided_at' => null,
                'updated_at' => now(),
            ];
            if (ScanVerdict::stored()) {
                $set += [ScanVerdict::REASON => null, ScanVerdict::COLUMN => null];
            }
            if (ColumnFormats::stored()) {
                $set += ColumnFormats::set(null);
            }
            $undo = Undo::before([(int)$row->id], true);
            // Only the decision that was read: a newer one by somebody else stays.
            [$changed, $follows, $other] = Retry::transaction(static function () use ($row, $set, $restored): array {
                $changed = DB::table(Tables::COLUMN)
                    ->where('id', $row->id)
                    ->where('source', 'admin')
                    ->where('verdict', $row->verdict)
                    ->when($row->class === null, fn ($q) => $q->whereNull('class'), fn ($q) => $q->where('class', $row->class))
                    ->update($set);
                $was = $row->verdict !== 'clear';
                $is = $restored['verdict'] !== 'clear';
                $place = $changed > 0 && $is !== $was ? [CallerColumns::place((int)$row->service_id, (string)$row->table_name, (string)$row->column_name)] : [];
                $turned = $is ? [$place, []] : [[], $place];

                return [$changed, LaterColumns::follow(...$turned), $turned[1]];
            });
            if ($changed > 0) {
                $this->healthTables = null;
                $this->linked = [];
                $this->suggestions = [];
                $this->counts = null;
                CallerColumns::withoutNeed((int)$row->service_id);
                PolicyVersion::bump();
                $label = $restored['class'] === null ? '' : Catalog::label($restored['class']) . ', ';
                Activity::log(
                    'decision',
                    'Took the decision back. The scan says: ' . match ($restored['verdict']) {
                        'masked' => $label . 'masked',
                        'review' => $label . 'to review',
                        default => 'nothing recognized',
                    },
                    ColumnId::format($serviceName, (string)$row->table_name, (string)$row->column_name),
                    ['from' => $row->class, 'to' => $restored['class'], 'undecided' => true, 'verdict' => $restored['verdict']] + LaterColumns::meta($follows, $other) + ($undo?->after()->meta() ?? [])
                );
                LaterColumns::tell($follows);
            }
        }

        return $this->reread((int)$row->id, $serviceName);
    }

    private function reread(int $rowId, string $serviceName): array
    {
        $this->listsLinked = true;

        return $this->wire(DB::table(Tables::COLUMN)->where('id', $rowId)->first(self::fields()), $serviceName);
    }

    /** @throws BadRequestException */
    private static function reason(mixed $value): ?string
    {
        if ($value === null) {
            return null;
        }
        if (!is_string($value)) {
            throw new BadRequestException('reason must be a text.');
        }
        $text = trim((string)preg_replace('/[\s\p{C}]+/u', ' ', $value));
        if (mb_strlen($text) > self::REASON_LENGTH) {
            throw new BadRequestException('reason can have up to ' . self::REASON_LENGTH . ' characters.');
        }

        return $text === '' ? null : $text;
    }

    /** @return list<string> */
    private static function fields(): array
    {
        return array_merge(
            self::COLUMNS,
            ScanVerdict::stored() ? [ScanVerdict::REASON, ScanVerdict::COLUMN] : [],
            ColumnFormats::stored() ? [ColumnFormats::COLUMN, ColumnFormats::KEY_KIND, ColumnFormats::KEY_REF] : [],
            ColumnFormats::storesWho() ? [ColumnFormats::BY, ColumnFormats::AT] : []
        );
    }

    /**
     * The wire shape of one dm_column row (Column).
     *
     * `checked` is about the scan, whoever decided about the column: false when it found nothing
     * and could not look at the values, with unchecked_reason key_column, no_values or few_values.
     * `reason_needed`: "not personal" should say why here (ReasonNeeded).
     *
     * `why`: why it is masked or to review, in a few words (Why), null for a column that comes as it is stored.
     *
     * `formats`: what the column can be masked as, each with an example, `own_format` the one chosen
     * for this column (null: it has the one of its class); `json_type` and `json` of each: what a program finds in an
     * answer, `json_type` of the column: what it finds without masking (Support\JsonType). `linked` and `dates`: the columns to
     * decide about together (LinkedColumns); null in the list of a whole database.
     *
     * `format_from` says where the format comes from: `column` (chosen for this one), `class` (chosen for its class) or
     * `default`; `format_by` and `format_at` who chose it when, null where nobody did or nobody wrote it down.
     *
     * `alike`: for a key that comes as it is stored and names the same record as sensitive ones: `class`, `with` (their
     * ids), and `decided`, whether a person decided about this one. A caller masked as a whole gets both sides masked
     * alike (Callers\ColumnPlan), whether or not somebody decided about each of them.
     *
     * `stands`: the group it is in (Support\ColumnGroups): personal, decide, not_personal or nothing_found.
     *
     * `matches`: for a key linked to others: the ones that come as the same stand-in (matches()).
     *
     * `suggestions`: why somebody may want to look at a column again that comes as it is stored (Suggestions).
     *
     * `gets`: how many callers get its real values now, of those who can read the table ({real, total}), and
     * in `new_keys` what keys made from now on and scripts get, masked or real;
     * `example` is what the others get, or would.
     */
    public function wire(object $row, string $serviceName): array
    {
        $verdict = self::verdict($row->verdict);
        $class = Catalog::has($row->class) ? (string)$row->class : null;
        $tier = $class !== null ? Catalog::tierOf($class) : null;
        $score = max(0, min(100, (int)$row->score));

        $evidence = self::decodeJson($row->evidence);
        $lines = [];
        foreach ((array)($evidence['lines'] ?? []) as $line) {
            if (is_array($line) && isset($line['text'])) {
                $lines[] = [
                    'points' => (int)($line['points'] ?? 0),
                    'kind' => (string)($line['kind'] ?? 'context'),
                    'text' => (string)$line['text'],
                ];
            }
        }
        $shapes = [];
        foreach ((array)($evidence['shapes'] ?? []) as $shape) {
            if (is_array($shape) && count($shape) >= 2) {
                $shapes[] = [(string)$shape[0], (int)$shape[1]];
            }
        }

        $unchecked = $verdict === 'clear' || $row->source === 'admin' ? ScanVerdict::unchecked($evidence) : null;
        $format = ($verdict === 'clear' || $class === null) ? null : ColumnFormats::of($row);
        $example = $format === null ? null : $this->example($row, $class, $format);
        $own = $format === null ? null : $row->{ColumnFormats::COLUMN} ?? null;
        $chosen = $format === null || $own !== null ? null : $this->chosenForClass($class);
        $suggestions = $verdict === 'clear' ? ($this->suggestions[(int)$row->service_id] ??= new Suggestions((int)$row->service_id))->of((int)$row->id) : [];
        $reason = $row->source === 'admin' && $verdict === 'clear' ? ($row->{ScanVerdict::REASON} ?? null) : null;

        return [
            'id' => ColumnId::format($serviceName, (string)$row->table_name, (string)$row->column_name),
            'service' => $serviceName,
            'table' => (string)$row->table_name,
            'column' => (string)$row->column_name,
            'type' => (string)($row->db_type ?? ''),
            'verdict' => $verdict,
            'class' => $verdict === 'clear' ? null : $class,
            'tier' => $verdict === 'clear' ? null : $tier,
            'group' => $verdict === 'clear' ? null : Catalog::groupOf($class),
            'source' => $row->source === 'admin' ? 'admin' : 'detected',
            'decided_by' => $row->source === 'admin' ? $row->decided_by : null,
            'decided_at' => $row->source === 'admin' ? Time::iso($row->decided_at) : null,
            'made_by' => MadeUpData::decided($row) ? 'sample_data' : null,
            'reason' => $reason,
            'reason_needed' => ReasonNeeded::of($row, $this->healthTables ??= ReasonNeeded::healthTables()),
            'checked' => $unchecked === null,
            'unchecked_reason' => $unchecked,
            'why' => Why::of($row, $lines),
            'confidence' => $score,
            'example' => $example,
            'format' => $format,
            'own_format' => $own,
            'format_from' => $format === null ? null : ($own !== null ? 'column' : ($chosen !== null ? 'class' : 'default')),
            'format_by' => $format === null ? null : ($own !== null ? $row->{ColumnFormats::BY} ?? null : $chosen?->updated_by),
            'format_at' => $format === null ? null : Time::iso($own !== null ? $row->{ColumnFormats::AT} ?? null : $chosen?->updated_at),
            'formats' => $format === null ? [] : $this->formats($row, $class),
            'json_type' => JsonType::of($row->db_type ?? null),
            'key' => ($row->{ColumnFormats::KEY_KIND} ?? null) === null ? null : ['kind' => $row->{ColumnFormats::KEY_KIND}, 'ref' => $row->{ColumnFormats::KEY_REF}],
            'alike' => $this->alike($row, $serviceName),
            'matches' => $this->matches($row, $serviceName),
            'linked' => $this->others($row, $serviceName, 'keysWith'),
            'dates' => $this->others($row, $serviceName, 'datesWith'),
            'gets' => ($this->counts ??= new Counts())->of($row, $serviceName),
            'suggestions' => $suggestions,
            'stands' => ColumnGroups::of($verdict, $row->source === 'admin', $reason, $unchecked, $suggestions),
            'evidence' => [
                'total' => (int)($evidence['total'] ?? $score),
                'threshold_mask' => (int)($evidence['threshold_mask'] ?? 70),
                'threshold_review' => (int)($evidence['threshold_review'] ?? 40),
                'lines' => $lines,
                'shapes' => $shapes,
            ],
        ];
    }

    /**
     * @return array{0:object,1:string} the dm_column row and the service name
     * @throws BadRequestException|NotFoundException
     */
    private function find(string $id): array
    {
        $candidates = ColumnId::candidates($id);
        if ($candidates === []) {
            throw new BadRequestException("Invalid column id '$id'. Use service.table.column.");
        }
        $info = self::coveredService($candidates[0]['service']);
        foreach ($candidates as $c) {
            $rows = DB::table(Tables::COLUMN)
                ->where('service_id', $info['id'])
                ->where('table_name', $c['table'])
                ->where('column_name', $c['column'])
                ->get(self::fields());
            foreach ($rows as $row) {
                // Exact names only: a case- or accent-insensitive collation must not pick "Email" for "email".
                if ((string)$row->table_name === $c['table'] && (string)$row->column_name === $c['column']) {
                    return [$row, $info['name']];
                }
            }
        }

        throw new NotFoundException("Column '$id' not found. Scan the service first.");
    }

    /** @throws NotFoundException */
    private static function coveredService(string $name): array
    {
        $info = Coverage::byName($name);
        if ($info === null || !$info['covered']) {
            throw new NotFoundException("'$name' is not a database service Data Masking covers.");
        }

        return $info;
    }

    /** @return list<array{format:string,label:string,example:?string}> */
    private function formats(object $row, string $class): array
    {
        $allowed = ColumnFormats::allowed($class, (string)$row->column_name, $row->db_type, $row->{ColumnFormats::KEY_KIND} ?? null);

        return array_map(fn (string $format) => [
            'format' => $format, 'label' => Catalog::formatLabel($format), 'example' => $this->example($row, $class, $format),
        ] + $this->inJson($row, $class, $format), $allowed);
    }

    /**
     * How a program finds the column with this format in an answer: the kind of value (Support\JsonType) and an
     * example, exactly as it stands in the JSON.
     *
     * @return array{json_type:string,json:string|int|null}
     */
    public function inJson(object $row, string $class, string $format): array
    {
        $type = JsonType::masked(JsonType::of($row->db_type ?? null), $format);
        $example = $type === JsonType::NULL ? null : $this->example($row, $class, $format);

        return ['json_type' => $type, 'json' => $type === JsonType::NUMBER && is_numeric($example) ? (int)$example : $example];
    }

    /** @return list<array{id:string,table:string,column:string,verdict:string,class:?string,format:?string}>|null */
    private function others(object $row, string $serviceName, string $which): ?array
    {
        if (!$this->listsLinked) {
            return null;
        }
        $linked = $this->linked[(int)$row->service_id] ??= new LinkedColumns([(int)$row->service_id]);

        return array_map(static function (object $other) use ($serviceName): array {
            $verdict = self::verdict($other->verdict);
            $class = $verdict !== 'clear' && Catalog::has($other->class) ? (string)$other->class : null;

            return [
                'id' => ColumnId::format($serviceName, (string)$other->table_name, (string)$other->column_name),
                'table' => (string)$other->table_name,
                'column' => (string)$other->column_name,
                'verdict' => $verdict,
                'class' => $class,
                'format' => $class === null ? null : ColumnFormats::of($other),
            ];
        }, $linked->$which((int)$row->id));
    }

    /** @return array{class:?string,with:list<string>,decided:bool}|null */
    private function alike(object $row, string $serviceName): ?array
    {
        if (self::verdict($row->verdict) !== 'clear') {
            return null;
        }
        $linked = $this->linked[(int)$row->service_id] ??= new LinkedColumns([(int)$row->service_id]);
        $with = array_values(array_filter($linked->keysWith((int)$row->id), static fn (object $other): bool => self::verdict($other->verdict) !== 'clear'));
        if ($with === []) {
            return null;
        }
        $classes = array_values(array_filter(array_column($with, 'class'), Catalog::has(...)));

        return [
            'class' => $classes[0] ?? null,
            'with' => array_map(static fn (object $other): string => ColumnId::format($serviceName, (string)$other->table_name, (string)$other->column_name), $with),
            'decided' => $row->source === 'admin',
            'as_linked' => $this->asLinked($row, $classes[0] ?? null, $with),
        ];
    }

    /**
     * What a caller gets of a key that is masked only with the keys linked to it (Callers\ColumnPlan): the format
     * and an example, the same as theirs where it is the same stand-in.
     *
     * @param list<object> $with the sensitive keys
     * @return array{format:string,example:?string,json_type:string,json:string|int|null}|null
     */
    private function asLinked(object $row, ?string $class, array $with): ?array
    {
        if ($class === null) {
            return null;
        }
        $as = clone $row;
        $as->class = $class;
        $format = ColumnFormats::of($as);
        if ($format === null) {
            return null;
        }
        foreach (self::isStandIn($format) ? $with : [] as $other) {
            if (Catalog::has($other->class) && ColumnFormats::of($other) === $format) {
                $as = clone $row;
                $as->class = (string)$other->class;
                $as->examples = DB::table(Tables::COLUMN)->where('id', $other->id)->value('examples');
                break;
            }
        }

        return ['format' => $format, 'example' => $this->example($as, $as->class, $format)] + $this->inJson($as, $as->class, $format);
    }

    /** Formats that turn the same value into the same stand-in, whatever the column. */
    private static function isStandIn(?string $format): bool
    {
        return in_array($format, [ColumnFormats::NUMBER, 'token'], true);
    }

    /**
     * For a key that names the same record as others of which some are sensitive: `with`, the ids of those that come as
     * the same stand-in for a caller masked as a whole, so records can be matched; `apart`, the ids of those that do not.
     * Null for any other column. It says what the formats do, before a caller exists.
     *
     * @return array{with:list<string>,apart:list<string>}|null
     */
    private function matches(object $row, string $serviceName): ?array
    {
        $linked = $this->linked[(int)$row->service_id] ??= new LinkedColumns([(int)$row->service_id]);
        $others = $linked->keysWith((int)$row->id);
        $class = static fn (object $one): ?string => self::verdict($one->verdict) !== 'clear' && Catalog::has($one->class) ? (string)$one->class : null;
        $classes = array_values(array_filter(array_map($class, [$row, ...$others])));
        if ($others === [] || $classes === []) {
            return null;
        }
        $format = static function (object $one) use ($class, $classes): ?string {
            $as = clone $one;
            $as->class = $class($one) ?? $classes[0];

            return ColumnFormats::of($as);
        };
        $own = $format($row);
        $out = ['with' => [], 'apart' => []];
        foreach ($others as $other) {
            $same = self::isStandIn($own) && $format($other) === $own;
            $out[$same ? 'with' : 'apart'][] = ColumnId::format($serviceName, (string)$other->table_name, (string)$other->column_name);
        }

        return $out;
    }

    /** What an administrator chose for a class: updated_by and updated_at; null while it has the default. */
    private function chosenForClass(string $class): ?object
    {
        $this->chosen ??= DB::table(Tables::MASK_FORMAT)->get(['class', 'updated_by', 'updated_at'])->keyBy('class')->all();

        return $this->chosen[$class] ?? null;
    }

    /** The masked example of a dm_column row for the format it has. */
    public function exampleOf(object $row, string $class): ?string
    {
        $format = ColumnFormats::of($row);

        return $format === null ? null : $this->example($row, $class, $format);
    }

    /** An example of a column in a format that is not its own: a caller's, or that of a column held back. */
    public function exampleAs(object $row, ?string $class, string $format): ?string
    {
        if ($format === ColumnFormats::HELD) {
            return Masker::HELD;
        }

        return $this->example($row, (string)$class, $format);
    }

    /** Stored masked example for $format; else a masked made-up value of the type or class. */
    private function example(object $row, string $class, string $format): ?string
    {
        foreach ((array)self::decodeJson($row->examples) as $e) {
            if (is_array($e) && ($e['format'] ?? null) === $format) {
                $value = $e['value'] ?? null;

                return $value === null ? null : (string)$value;
            }
        }
        if ($format === 'null') {
            return null;
        }
        $masker = $this->masker();
        $sample = ColumnFormats::sample($format, $row->db_type) ?? Catalog::sample($class);
        if ($masker === null || $sample === null) {
            return null;
        }
        try {
            $masked = $masker->mask($sample, $class, $format);

            return $masked === null ? null : (string)$masked;
        } catch (\Throwable $e) {
            return null;
        }
    }

    private function masker(): ?object
    {
        if ($this->masker === null) {
            $this->masker = false;
            if (class_exists(self::MASKER)) {
                try {
                    $this->masker = app()->bound(self::MASKER) ? app(self::MASKER) : new (self::MASKER)();
                } catch (\Throwable $e) {
                    $this->masker = false;
                }
            }
        }

        return $this->masker === false ? null : $this->masker;
    }

    private static function verdict(mixed $verdict): string
    {
        return in_array($verdict, ['masked', 'review', 'clear'], true) ? $verdict : 'review';
    }

    private static function decodeJson(mixed $json): array
    {
        if (!is_string($json) || $json === '') {
            return [];
        }
        $value = json_decode($json, true);

        return is_array($value) ? $value : [];
    }
}
