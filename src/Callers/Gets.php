<?php

namespace DreamFactory\Core\Masking\Callers;

use DreamFactory\Core\Masking\Support\AccessRules;
use DreamFactory\Core\Masking\Support\CallerColumns;
use DreamFactory\Core\Masking\Support\Catalog;
use DreamFactory\Core\Masking\Support\ColumnFormats;
use DreamFactory\Core\Masking\Support\EffectiveValues;
use DreamFactory\Core\Masking\Support\Subject;
use Illuminate\Support\Facades\DB;

/**
 * What callers get under given settings (EffectiveValues), column by column, for lists, previews and
 * the record of changes. Administrators are asked about together: where a grant decides, it is what
 * those without one get, unless all of them have one.
 *
 * The settings may change their `columns` while this is used, nothing else.
 */
final class Gets
{
    /** What form() says, besides `format:` and a format. */
    public const REAL = 'real';
    public const MASKED = 'masked';
    public const HELD = 'held';
    public const FORMAT = 'format:';
    /** Nothing of it, because somebody chose so for the caller. */
    public const NOTHING = self::FORMAT . CallerColumns::NOTHING;

    private readonly EffectiveValues $values;
    /** @var array<string,bool> */
    private array $general = [];
    private ?bool $allGranted = null;

    public function __construct(public readonly AccessRules $rules, private readonly Reach $reach)
    {
        $this->values = EffectiveValues::with($rules);
    }

    /** Real for a tier, without the columns of its own. */
    public function general(Subject $who, ?string $tier): bool
    {
        return $this->general[$who->key() . '|' . $who->adminId . '|' . $tier] ??= $who->admin && $who->adminId === null
            ? match (CallerPlan::profile($this->rules, $who)) {
                'real' => true,
                'mixed' => $this->allGranted(),
                default => false,
            }
            : $this->values->getsReal($who, $tier);
    }

    /** Real for a column. One that is not sensitive is real, unless it is masked for this caller with a linked key. */
    public function column(Subject $who, string $place): bool
    {
        $row = $this->reach->column($place);
        if ($row !== null && $row->sensitive) {
            return $this->values->column($who, $place, fn (Subject $s): bool => $this->general($s, $row->tier));
        }

        return $row === null || ($this->classOf($who, $place) === null && !$this->values->holds($who, $place));
    }

    /**
     * What a caller gets of a column, in one word: real, masked (as everybody does who gets it masked), held (nothing,
     * until somebody decides about it), or format:<format>, masked in a form of the caller's own; format:nothing is what
     * somebody chose to be nothing.
     */
    public function form(Subject $who, string $place): string
    {
        if ($this->column($who, $place)) {
            return self::REAL;
        }
        if ($this->isNothing($who, $place)) {
            return self::NOTHING;
        }
        $row = $this->reach->column($place);
        if (($row === null || $row->verdict !== 'masked') && $this->values->holds($who, $place)) {
            return self::HELD;
        }
        if ($row === null || !$row->sensitive) {
            return self::MASKED;
        }
        $general = ColumnFormats::of($row) ?? 'redact';
        $format = $this->values->formatOf($who, $place, $general, $row->tier, static fn (string $f): bool => ColumnFormats::allows($row, $f));

        return $format === $general ? self::MASKED : self::FORMAT . $format;
    }

    /** How the column is masked for the caller (Masker), null where it comes as it is stored. */
    public function formatOf(Subject $who, string $place): ?string
    {
        return $this->formatFor($place, $this->form($who, $place), $this->classOf($who, $place));
    }

    /** The format behind a word of form(). */
    public function formatFor(string $place, string $form, ?string $class = null): ?string
    {
        $row = $this->reach->column($place);
        if ($form === self::REAL || $row === null) {
            return null;
        }
        if ($form === self::NOTHING) {
            return ColumnFormats::held((string)$row->column_name, $row->db_type ?? null, $row->{ColumnFormats::KEY_KIND} ?? null);
        }
        if (str_starts_with($form, self::FORMAT)) {
            return substr($form, strlen(self::FORMAT));
        }
        if ($form === self::HELD && ($class === null || $row->sensitive)) {
            return ColumnFormats::held((string)$row->column_name, $row->db_type ?? null, $row->{ColumnFormats::KEY_KIND} ?? null);
        }
        $as = clone $row;
        $as->class = $row->sensitive ? $row->class : $class;

        return Catalog::has($as->class) ? ColumnFormats::of($as) ?? 'redact' : 'redact';
    }

    /**
     * Does anybody this entry stands for get the column real? Other than column() only for
     * administrators where a grant decides: those who have one do.
     */
    public function anybody(Subject $who, string $place): bool
    {
        $row = $this->reach->column($place);
        if ($row === null || !$row->sensitive) {
            return $this->column($who, $place);
        }

        return $this->values->column($who, $place, fn (Subject $s): bool => $this->anybodyInGeneral($s, $row->tier));
    }

    /**
     * What a change means for one column: real or masked before and after, null when nobody gets
     * anything else.
     *
     * @return array{0:bool,1:bool}|null
     */
    public static function change(self $was, self $is, Subject $who, string $place): ?array
    {
        foreach (['column', 'anybody'] as $gets) {
            [$from, $to] = [$was->$gets($who, $place), $is->$gets($who, $place)];
            if ($from !== $to) {
                return [$from, $to];
            }
        }

        return null;
    }

    /**
     * The same in the words of form(): also when it is masked before and after, but otherwise.
     *
     * @return array{0:string,1:string}|null
     */
    public static function changeOfForm(self $was, self $is, Subject $who, string $place): ?array
    {
        $change = self::change($was, $is, $who, $place);
        [$from, $to] = [$was->form($who, $place), $is->form($who, $place)];
        if ($change === null) {
            return $from === $to ? null : [$from, $to];
        }

        // Real for those among the administrators who have a grant.
        return [$change[0] ? self::REAL : ($from === self::REAL ? self::MASKED : $from), $change[1] ? self::REAL : ($to === self::REAL ? self::MASKED : $to)];
    }

    private function anybodyInGeneral(Subject $who, ?string $tier): bool
    {
        return $this->general($who, $tier) || ($who->admin && $who->adminId === null && CallerPlan::profile($this->rules, $who) === 'mixed');
    }

    /** Without the caller's own setting for this column, but with that of the role behind an AI session. */
    public function inGeneral(Subject $who, string $place): bool
    {
        $row = $this->reach->column($place);

        return $row === null || !$row->sensitive || $this->general($who, $row->tier);
    }

    /** Does the column come otherwise than the caller gets its kind in general? */
    public function isException(Subject $who, string $place): bool
    {
        if ($this->column($who, $place) !== $this->inGeneral($who, $place) || !in_array($this->form($who, $place), [self::REAL, self::MASKED], true)) {
            return true;
        }
        $row = $this->reach->column($place);

        return $row !== null && $row->sensitive && $this->anybody($who, $place) !== $this->anybodyInGeneral($who, $row->tier);
    }

    /** Whether somebody decided that this caller, or the role behind an AI session, gets the column as it is stored. */
    public function isAnswered(Subject $who, string $place): bool
    {
        foreach ([$who, $who->behind()] as $s) {
            $row = $this->values->columnsOf($s)[$place] ?? null;
            if ($row !== null) {
                return $row['gets'] === CallerColumns::REAL;
            }
        }

        return false;
    }

    /** Whether somebody chose that the caller, or whoever is behind it, gets nothing of the column. */
    public function isNothing(Subject $who, string $place): bool
    {
        foreach ($who->ai ? [$who, $who->behind()] : [$who] as $s) {
            if (CallerColumns::isNothing($this->values->columnsOf($s)[$place] ?? null)) {
                return true;
            }
        }

        return false;
    }

    /** What a column that is not sensitive is masked as for this caller; null when it is not. */
    public function classOf(Subject $who, string $place): ?string
    {
        foreach ([$who, $who->behind()] as $s) {
            $row = $this->values->columnsOf($s)[$place] ?? null;
            if ($row !== null && CallerColumns::covers($row['gets']) && $row['class'] !== null) {
                return $row['class'];
            }
        }

        return null;
    }

    /** @return list<string> places set for the caller or for whoever is behind it, whether they matter now or not */
    public function places(Subject $who): array
    {
        return array_map('strval', array_keys($this->values->columnsOf($who) + ($who->ai ? $this->values->columnsOf($who->behind()) : [])));
    }

    /** @return list<string> the columns of tables the caller can read that come otherwise than in general */
    public function exceptions(Subject $who): array
    {
        $places = $this->places($who);
        $this->reach->load($places);

        return array_values(array_filter($places, function (string $place) use ($who): bool {
            [$service, $table] = CallerColumns::parts($place);

            return $this->reach->column($place) !== null && $this->reach->covers($place) && $this->reach->mayRead($who, $service, $table) && $this->isException($who, $place);
        }));
    }

    private function allGranted(): bool
    {
        if ($this->allGranted === null) {
            $admins = DB::table('user')->where('is_sys_admin', true)->where('is_active', true)
                ->whereNotExists(static function ($q): void {
                    $q->select(DB::raw(1))->from('user_to_app_to_role')->whereColumn('user_to_app_to_role.user_id', 'user.id');
                })->pluck('id')->map(static fn ($id) => (int)$id)->all();
            $this->allGranted = $admins !== [] && array_diff($admins, array_keys($this->rules->grants)) === [];
        }

        return $this->allGranted;
    }
}
