<?php

namespace DreamFactory\Core\Masking\Callers;

use DreamFactory\Core\Exceptions\BadRequestException;
use DreamFactory\Core\Masking\Support\AccessRules;
use DreamFactory\Core\Masking\Support\CallerColumns;
use DreamFactory\Core\Masking\Support\Catalog;
use DreamFactory\Core\Masking\Support\ColumnFormats;
use DreamFactory\Core\Masking\Support\Subject;

/**
 * Single columns otherwise than a caller gets them in general: works out what to store. Runs after
 * CallerPlan, which decides about callers as a whole.
 *
 *  - What a caller gets anyway is not stored. A caller that is masked or real as a whole keeps the
 *    columns that differ from that.
 *  - Keys that name the same record come alike (Reach::linkedWith()): in the tables the caller can read
 *    either all of them are real or all are masked, as the same stand-in. `links` says which way.
 *  - A role decides for its AI sessions as it does as a whole: a column masked for the role is masked
 *    for them; a column given to the role is theirs only when they are named.
 *  - A column without a settled kind can be held back (`held`); one with a kind is masked then. A masked column can
 *    have a format of the caller's own (`format:year_month`). Both are for roles and for new keys. A held key takes the
 *    keys linked to it along, as a masked one does. A linked key has no format of its own for one caller: its
 *    stand-in would not match the others any more.
 *  - `real` for a role of a column somebody still has to decide about is an answer for this role: it is stored although
 *    the role gets the column already, stays when the column gets a kind, and changes nothing for anybody else.
 */
final class ColumnPlan
{
    public const MASKED = 'masked';
    public const REAL = 'real';
    public const KEEP = 'keep';
    public const HELD = Gets::HELD;
    private const NOTHING = Gets::NOTHING;
    public const LINKS = [self::MASKED, self::REAL, self::KEEP];

    private Gets $gets;
    /** @var array<string,Subject> switch => who */
    private array $who = [];
    /** @var array<string,array<string,true>> switch => places that come as in general again */
    private array $cleared = [];
    /** @var array<string,array<string,true>>|null CallerColumns::byServer() */
    private ?array $byServer = null;

    private function __construct(private readonly AccessRules $after, private readonly Reach $reach)
    {
        $this->gets = new Gets($after, $reach);
    }

    /**
     * @param AccessRules $after what CallerPlan made of $before; its `columns` are changed
     * @param list<array{caller:array,values:?string,columns:array<string,?string>,links:?string}> $changes
     *        columns: place => masked, held, format:<format> (format:nothing: Gets::NOTHING), real, or null for "as the caller gets it in general"
     * @throws BadRequestException
     */
    public static function make(AccessRules $before, AccessRules $after, array $callers, Reach $reach, array $changes): void
    {
        $plan = new self($after, $reach);
        $plan->who = array_column($callers, 'subject', 'switch');
        $whole = $named = $links = $names = [];
        foreach ($changes as $change) {
            $switch = $change['caller']['switch'];
            $names[$switch] = $change['caller']['name'];
            $whole[$switch] = ($whole[$switch] ?? false) || $change['values'] !== null;
            $links[$switch] = $change['links'] ?? $links[$switch] ?? null;
            foreach ($change['columns'] as $place => $values) {
                if (array_key_exists($place, $named[$switch] ?? []) && $named[$switch][$place] !== $values) {
                    throw new BadRequestException("Callers with the role of $names[$switch] always get the same. Send the same values of " . $reach->id((string)$place) . ' for all of them.');
                }
                $named[$switch][$place] = $values;
            }
        }
        foreach ([false, true] as $ai) { // AI sessions follow from the role and the administrators
            foreach ($names as $switch => $name) {
                $who = $plan->who[$switch];
                if ($who->ai === $ai) {
                    $plan->caller($who, $name, $whole[$switch], $named[$switch] ?? [], $links[$switch]);
                }
            }
        }
        $plan->pin($before, $whole, $named);
        $after->columns = array_filter($after->columns);
    }

    /**
     * Single columns for keys made from now on and for scripts. Everybody there is keeps what they get: who
     * would get such a column otherwise than before has it written down for itself. Runs after make().
     *
     * @param AccessRules $after its `columns` are changed
     * @param array<string,?string> $columns place => masked, held, format:<format>, real, or null for "as new keys get everything"
     * @throws BadRequestException
     */
    public static function newKeys(AccessRules $after, array $callers, Reach $reach, array $columns, ?string $links): void
    {
        if ($columns === []) {
            return;
        }
        $plan = new self($after, $reach);
        $had = new Gets(clone $after, $reach);
        $was = $after->columns[Subject::NEW_KEYS] ?? [];
        $plan->caller(Subject::role(null), 'New keys and scripts', false, $columns, $links);
        $is = $after->columns[Subject::NEW_KEYS] ?? [];
        $places = array_values(array_filter(
            array_map('strval', array_keys($was + $is)),
            static fn (string $place): bool => ($was[$place] ?? null) !== ($is[$place] ?? null)
        ));
        $reach->load($places);
        $roles = [];
        foreach ($callers as $caller) {
            if ($caller['role_id'] !== null) {
                $roles[(int)$caller['role_id']] = true;
            }
        }
        foreach ([false, true] as $ai) { // AI sessions follow from the role
            foreach (array_keys($roles) as $id) {
                $plan->withoutNeed(Subject::role($id, $ai), $places);
            }
        }
        foreach ([false, true] as $ai) {
            foreach (array_keys($roles) as $id) {
                $plan->keep($had, Subject::role($id, $ai), $places);
            }
        }
        $after->columns = array_filter($after->columns);
    }

    /**
     * What was written down only because new keys got it otherwise goes with that.
     *
     * @param list<string> $places
     */
    private function withoutNeed(Subject $who, array $places): void
    {
        $key = (string)$who->key();
        foreach ($places as $place) {
            $row = $this->after->columns[$key][$place] ?? null;
            // Without new keys having it otherwise, `general` says nothing.
            $needless = $row !== null && ($row['gets'] === CallerColumns::GENERAL
                ? !isset($this->after->columns[Subject::NEW_KEYS][$place])
                : !$this->isAnswer($who, $place, $row['gets']) && $this->withoutOwn($who, $place) === $this->gets->form($who, $place));
            if ($needless) {
                unset($this->after->columns[$key][$place]);
            }
        }
    }

    /** @param list<string> $places */
    private function keep(Gets $had, Subject $who, array $places): void
    {
        $key = (string)$who->key();
        foreach ($places as $place) {
            [$service, $table] = CallerColumns::parts($place);
            $form = $had->form($who, $place);
            if (!$this->reach->mayRead($who, $service, $table) || $this->gets->form($who, $place) === $form) {
                continue;
            }
            $this->after->columns[$key][$place] = $form === Gets::REAL && !$who->ai && $this->newKeysHold($place)
                ? CallerColumns::row(CallerColumns::GENERAL)
                : $this->rowFor($form, $place, $had->classOf($who, $place));
        }
    }

    /** A hold for new keys on a column without a settled kind. Whoever is not held has nothing said about it: once it has a kind, it comes as their kinds do. */
    private function newKeysHold(string $place): bool
    {
        return ($this->after->columns[Subject::NEW_KEYS][$place]['gets'] ?? null) === self::HELD && $this->reach->column($place)?->sensitive === false;
    }

    /** What a stored row says, whatever is behind the caller. */
    private function formOf(array $row, string $place): string
    {
        $format = $row['format'] ?? null;

        return match (true) {
            CallerColumns::isNothing($row) => self::NOTHING,
            $row['gets'] === self::HELD && $this->reach->column($place)?->verdict === 'masked' => Gets::MASKED,
            $format === null || $format === $this->gets->formatFor($place, Gets::MASKED) => $row['gets'],
            default => Gets::FORMAT . $format,
        };
    }

    /** What to store so that a caller gets a column in this form. */
    private function rowFor(string $form, string $place, ?string $class): array
    {
        $class = $form === Gets::REAL || $this->reach->column($place)?->sensitive ? null : $class;

        if ($form === self::NOTHING) {
            return CallerColumns::row(CallerColumns::HELD, $class, CallerColumns::NOTHING);
        }

        return str_starts_with($form, Gets::FORMAT)
            ? CallerColumns::row(self::MASKED, null, substr($form, strlen(Gets::FORMAT)))
            : CallerColumns::row($form, $class);
    }

    private function caller(Subject $who, string $name, bool $whole, array $named, ?string $links): void
    {
        $key = $who->key();
        if ($whole) {
            foreach ($this->after->columns[$key] ?? [] as $place => $row) {
                // Set for a linked key: found again below, where it is still needed. Or what it gets as it is.
                if (($row['class'] !== null && $row['gets'] === self::MASKED)
                    || (!$this->isAnswer($who, (string)$place, $row['gets']) && $row['gets'] !== CallerColumns::GENERAL && $this->withoutOwn($who, (string)$place) === $this->formOf($row, (string)$place))) {
                    unset($this->after->columns[$key][$place]);
                }
            }
        }
        $groups = [];
        foreach ($named as $place => $values) {
            $place = (string)$place;
            $group = $this->reach->linkedWith($place);
            $group = count($group) < 2 ? null : $group;
            if ($values === null) {
                foreach ($links === self::KEEP ? [$place] : $group ?? [$place] as $one) {
                    unset($this->after->columns[$key][$one]);
                    $this->cleared[$key][$one] = true;
                    if (!$who->admin && !$who->ai && isset($this->after->columns[Subject::NEW_KEYS][$one])) {
                        // Nothing of its own would be what new keys get.
                        if ($this->newKeysHold((string)$one)) {
                            $this->after->columns[$key][$one] = CallerColumns::row(CallerColumns::GENERAL);
                            continue;
                        }
                        $this->set($who, $name, $one, $this->gets->inGeneral($who, $one) ? self::REAL : self::MASKED, $this->classFor($who, $group ?? []));
                    }
                }
            } else {
                if ($group !== null && $links !== self::KEEP && str_starts_with($values, Gets::FORMAT)) {
                    $this->refuseOnLinked($who, $name, $place, $values, $group, $named);
                }
                $this->set($who, $name, $place, $values, $this->classFor($who, $group ?? []));
            }
            if ($group !== null) {
                $groups[$group[0]] = $group;
            }
        }
        if ($links === self::KEEP) {
            return;
        }
        foreach ($whole ? $this->allGroups() : $groups as $group) {
            $values = array_unique(array_values(array_filter(array_intersect_key($named, array_flip($group)))));
            if (count($values) < 2) { // each of them named: as they are sent
                $this->alike($who, $name, $group, $values[0] ?? $links ?? self::MASKED);
            }
        }
    }

    /** @throws BadRequestException when the keys linked to this one would not come as the same stand-in any more */
    private function refuseOnLinked(Subject $who, string $name, string $place, string $values, array $group, array $named): void
    {
        $format = $this->gets->formatFor($place, $values);
        $others = array_values(array_filter($group, function (string $one) use ($who, $place, $values, $named, $format): bool {
            [$service, $table] = CallerColumns::parts($one);
            // Sent with it, or in this form already: they go on being alike.
            $alike = isset($named[$one]) ? $named[$one] === $values : $this->gets->formatOf($who, $one) === $format;

            return $one !== $place && !$alike && $this->reach->mayRead($who, $service, $table);
        }));
        if ($others !== [] && $format !== $this->gets->formatFor($place, Gets::MASKED)) {
            throw new BadRequestException($this->reach->id($place) . ' names the same record as ' . $this->reach->id($others[0]) . ", so both come alike. $name can't get one of them in a form of its own. Send links: keep to do it all the same.");
        }
    }

    /** Linked keys all real or all masked, where they are not. */
    private function alike(Subject $who, string $name, array $group, string $values): void
    {
        $readable = array_values(array_filter($group, function (string $place) use ($who): bool {
            [$service, $table] = CallerColumns::parts($place);

            return $this->reach->mayRead($who, $service, $table);
        }));
        $gets = array_map(fn (string $place): bool => $this->getsNow($who, $place, $values), $readable);
        if (count(array_unique($gets)) < 2) {
            return;
        }
        $class = $this->classFor($who, $group);
        foreach ($readable as $i => $place) {
            $row = $this->reach->column($place);
            if ($gets[$i] !== ($values === self::REAL) && ($class !== null || in_array($values, [self::HELD, self::NOTHING], true) || ($row !== null && $row->sensitive))) {
                $this->set($who, $name, $place, $values, $class);
            }
        }
    }

    private function set(Subject $who, string $name, string $place, string $values, ?string $class): void
    {
        $key = (string)$who->key();
        $row = $this->reach->column($place);
        if ($values === self::HELD && $row !== null && $row->verdict === 'masked') {
            $values = self::MASKED; // it has a kind
        }
        $settled = $values === self::REAL && ($this->after->columns[$key][$place]['gets'] ?? null) === self::REAL;
        unset($this->after->columns[$key][$place]);
        if ($this->isSo($who, $place, $values)) {
            if ($settled || $this->isAnswer($who, $place, $values)) {
                $this->after->columns[$key][$place] = CallerColumns::row(self::REAL);
            }

            return;
        }
        $class = $row !== null && $row->sensitive ? null : $class;
        if ($values === self::NOTHING) {
            $this->after->columns[$key][$place] = $this->rowFor($values, $place, $class);

            return;
        }
        if (str_starts_with($values, Gets::FORMAT)) {
            $this->setFormat($who, $name, $place, $values);

            return;
        }
        if ($values === self::MASKED && $class === null && ($row === null || !$row->sensitive)) {
            throw new BadRequestException($this->reach->id($place) . ' is not marked as personal, so there is nothing to mask it as. Say what it is first (PATCH data_masking/column with a class).');
        }
        $this->after->columns[$key][$place] = CallerColumns::row($values, $class);
        if ($this->getsNow($who, $place, $values) === ($values === self::REAL)) {
            return;
        }
        // An AI session never gets more than what is behind it.
        $behind = $who->behind();
        if ($who->admin || isset($this->who[(string)$behind->key()])) {
            throw new BadRequestException($who->admin
                ? "$name can't get real values of " . $this->reach->id($place) . ' while administrators get them masked. Send real for admins as well.'
                : "$name can't get more than its role: " . $this->reach->id($place) . ' is masked for the keys and people with this role. Send real for one of them as well.');
        }
        $this->set($behind, $name, $place, $values, $class);
    }

    /** @throws BadRequestException */
    private function setFormat(Subject $who, string $name, string $place, string $values): void
    {
        $row = $this->reach->column($place);
        if ($row === null || !$row->sensitive || !Catalog::has($row->class)) {
            throw new BadRequestException($this->reach->id($place) . ' is not marked as personal, so there is no form to choose. Say what it is first (PATCH data_masking/column with a class).');
        }
        $format = substr($values, strlen(Gets::FORMAT));
        if (!ColumnFormats::allows($row, $format)) {
            throw new BadRequestException($this->reach->id($place) . ' can be masked as: '
                . implode(', ', ColumnFormats::allowed((string)$row->class, (string)$row->column_name, $row->db_type ?? null, $row->{ColumnFormats::KEY_KIND} ?? null)) . '.');
        }
        $this->after->columns[(string)$who->key()][$place] = CallerColumns::row(self::MASKED, null, $format);
        if ($this->gets->formatOf($who, $place) !== $format) {
            throw new BadRequestException("$name can't get more than its role: " . $this->reach->id($place) . ' shows less for the keys and people with this role. Change it for one of them first.');
        }
    }

    /** Whether `values` settles for a role what nobody has decided about the column, or what the server covered itself. */
    private function isAnswer(Subject $who, string $place, string $values): bool
    {
        return $values === self::REAL && !$who->admin && !$who->isNobody()
            && ($this->reach->isOpen($place) || isset(($this->byServer ??= CallerColumns::byServer())[(string)$who->key()][$place]));
    }

    /** Whether the caller gets the column so already. Columns without a kind are masked as well when they are held. */
    private function isSo(Subject $who, string $place, string $values): bool
    {
        $form = $who->admin ? null : $this->gets->form($who, $place);
        $sensitive = (bool)$this->reach->column($place)?->sensitive;

        return match (true) {
            $values === self::REAL, $form === null => $this->getsNow($who, $place, $values) === ($values === self::REAL),
            $form === $values => true,
            str_starts_with($values, Gets::FORMAT) => $form !== Gets::REAL && Gets::FORMAT . $this->gets->formatOf($who, $place) === $values,
            default => !$sensitive && in_array($values, [self::MASKED, self::HELD], true) && $form !== Gets::REAL,
        };
    }

    /** Real for all of them, where real values are wanted; for anybody, where masked ones are. */
    private function getsNow(Subject $who, string $place, string $wanted): bool
    {
        return $wanted === self::REAL ? $this->gets->column($who, $place) : $this->gets->anybody($who, $place);
    }

    /**
     * AI sessions nobody named keep the column as they had it, as long as the role behind them gets it.
     * An exception that ends (null) ends for them too.
     */
    private function pin(AccessRules $before, array $whole, array $named): void
    {
        $had = new Gets($before, $this->reach);
        foreach (array_unique([...array_keys($before->columns), ...array_keys($this->after->columns)]) as $key) {
            $human = Subject::fromKey((string)$key);
            if ($human === null || $human->ai || $human->isNobody()) {
                continue;
            }
            $ai = $human->admin ? Subject::admin(null, true) : Subject::role($human->roleId, true);
            $aiKey = (string)$ai->key();
            if ($whole[$aiKey] ?? false) {
                continue;
            }
            foreach (array_keys(($before->columns[$key] ?? []) + ($this->after->columns[$key] ?? [])) as $place) {
                $place = (string)$place;
                if (isset($this->cleared[$key][$place]) || array_key_exists($place, $named[$aiKey] ?? []) || ($before->columns[$key][$place] ?? null) === ($this->after->columns[$key][$place] ?? null)) {
                    continue;
                }
                $was = $had->column($ai, $place);
                if ($this->gets->column($ai, $place) !== $was && ($was === false || $this->gets->column($human, $place))) {
                    $row = $this->reach->column($place);
                    $sensitive = $row !== null && $row->sensitive;
                    $form = $was ? Gets::REAL : $had->form($ai, $place);
                    if ($was || $sensitive || in_array($form, [self::HELD, self::NOTHING], true) || $had->classOf($ai, $place) !== null) {
                        $this->after->columns[$aiKey][$place] = $this->rowFor($form, $place, $had->classOf($ai, $place));
                    }
                }
            }
        }
    }

    /** @return string Gets::form() if the caller had nothing of its own */
    private function withoutOwn(Subject $who, string $place): string
    {
        $key = (string)$who->key();
        $row = $this->after->columns[$key][$place];
        unset($this->after->columns[$key][$place]);
        $gets = $this->gets->form($who, $place);
        $this->after->columns[$key][$place] = $row;

        return $gets;
    }

    /** What a key is masked as that is not sensitive itself: as one it is linked to, one masked for this caller first. */
    private function classFor(Subject $who, array $group): ?string
    {
        $class = null;
        foreach ($group as $place) {
            $row = $this->reach->column($place);
            if ($row !== null && $row->sensitive && $row->class !== null) {
                if (!$this->gets->column($who, $place)) {
                    return (string)$row->class;
                }
                $class ??= (string)$row->class;
            }
        }

        return $class;
    }

    /** @return list<list<string>> the groups with a sensitive key: in the others nothing is masked */
    private function allGroups(): array
    {
        $out = [];
        foreach ($this->reach->linked()->keyGroups() as $group) {
            if (array_filter($group, static fn (object $row): bool => in_array($row->verdict, ['masked', 'review'], true)) !== []) {
                $out[] = array_map(self::placeOf(...), $group);
            }
        }
        $this->reach->load(array_merge([], ...$out));

        return $out;
    }

    private static function placeOf(object $row): string
    {
        return CallerColumns::place((int)$row->service_id, (string)$row->table_name, (string)$row->column_name);
    }
}
