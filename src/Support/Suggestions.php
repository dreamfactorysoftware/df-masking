<?php

namespace DreamFactory\Core\Masking\Support;

use DreamFactory\Core\Masking\Scanner\ScanVerdict;
use Illuminate\Support\Facades\DB;

/**
 * Columns that come as they are stored and may deserve a second look, each with the reason:
 *
 *  - same_name: a column of the same name in another table of the database is masked or to review;
 *  - linked: it names the same record as a key that is masked or to review (LinkedColumns);
 *  - with_person: a date, a place or an id in a table that holds the name of a person. Together with
 *    other data these can tell who somebody is.
 *
 * Only suggestions. They change no decision, mask nothing, and count nowhere. A column somebody marked
 * not sensitive with a reason has none; without a reason it has the first two, and not the third.
 * Reads names, types and verdicts from dm_column, never a value.
 */
final class Suggestions
{
    public const SAME_NAME = 'same_name';
    public const LINKED = 'linked';
    public const WITH_PERSON = 'with_person';

    public const DATE = 'date';
    public const PLACE = 'place';
    public const ID = 'id';

    private const PERSON_NAME = 'person_name';

    /** Most columns named with a suggestion. */
    private const MOST = 5;

    /** Names that say nothing about what a column holds. */
    private const COMMON = [
        'id', 'name', 'title', 'label', 'code', 'type', 'kind', 'status', 'state', 'value', 'data', 'text', 'description', 'number', 'no', 'key', 'date',
        'created', 'createdat', 'createdby', 'createddate', 'updated', 'updatedat', 'updatedby', 'modified', 'modifiedat', 'lastmodifieddate', 'deletedat', 'category', 'active', 'isactive', 'version', 'order', 'position', 'sort', 'amount', 'total', 'count',
    ];

    /** Dates of the record, not of the person. */
    private const RECORD_DATES = '/(?:^|_)(?:created|updated|modified|deleted|inserted|changed|synced|imported|exported|loaded|archived|timestamp|row|etl)(?:_|$)/';

    private const PLACES = '/(?:^|_)(?:city|town|village|municipality|district|borough|county|province|region|country|nationality|zip|zipcode|postcode|postal|location|place|birthplace|latitude|longitude|lat|lng|lon|geo|ort|wohnort|geburtsort|plz|postleitzahl|bundesland|land|ville|commune|pays|ciudad|municipio|provincia|citta|comune)(?:_|$)/';

    /** @var array<int,object> dm_column id => row */
    private array $rows = [];
    /** @var array<string,list<int>> name => ids of columns that are masked or to review */
    private array $flagged = [];
    /** @var array<string,int> table => id of its column with the name of a person */
    private array $people = [];
    private ?LinkedColumns $linked = null;

    public function __construct(private readonly int $serviceId)
    {
        $fields = ['id', 'table_name', 'column_name', 'verdict', 'class', 'source', 'db_type'];
        if (ScanVerdict::stored()) {
            $fields[] = ScanVerdict::REASON;
        }
        if (ColumnFormats::stored()) {
            array_push($fields, ColumnFormats::KEY_KIND, ColumnFormats::KEY_REF);
        }
        foreach (DB::table(Tables::COLUMN)->where('service_id', $serviceId)->orderBy('table_name')->orderBy('ordinal')->orderBy('id')->get($fields) as $row) {
            $id = (int)$row->id;
            $this->rows[$id] = $row;
            if (!self::isFlagged($row)) {
                continue;
            }
            $name = self::plain((string)$row->column_name);
            if ($name !== '' && !in_array($name, self::COMMON, true)) {
                $this->flagged[$name][] = $id;
            }
            if ($row->class === self::PERSON_NAME) {
                $this->people[(string)$row->table_name] ??= $id;
            }
        }
    }

    /**
     * @return list<array{code:string,what:?string,text:string,columns:list<array{table:string,column:string,verdict:string,class:?string}>}>
     *         `what`: date, place or id with with_person; `columns`: the ones the reason speaks of
     */
    public function of(int $id): array
    {
        $row = $this->rows[$id] ?? null;
        if ($row === null || self::isFlagged($row) || (string)($row->{ScanVerdict::REASON} ?? '') !== '') {
            return [];
        }
        $out = [];
        $linked = ($this->linked ??= new LinkedColumns([$this->serviceId]))->sensitiveWith($id);
        if ($linked !== []) {
            $out[] = self::say(self::LINKED, null, 'Names the same record as ' . self::names($linked) . ', which ' . self::judged($linked), $linked);
        }
        $same = array_map(fn (int $other): object => $this->rows[$other], $this->flagged[self::plain((string)$row->column_name)] ?? []);
        $same = array_values(array_filter($same, static fn (object $o): bool => $o->table_name !== $row->table_name));
        if ($same !== [] && $linked === []) {
            $out[] = self::say(self::SAME_NAME, null, 'Has the same name as ' . self::names($same) . ', which ' . self::judged($same), $same);
        }
        $person = $this->people[(string)$row->table_name] ?? null;
        $what = $person === null || $row->source === 'admin' || $out !== [] ? null : $this->kind($row);
        if ($what !== null) {
            $words = [self::DATE => 'A date', self::PLACE => 'A place', self::ID => 'An id'];
            $out[] = self::say(self::WITH_PERSON, $what, $words[$what] . ' in a table with the name of a person (' . $this->rows[$person]->column_name . ')', [$this->rows[$person]]);
        }

        return $out;
    }

    /**
     * The first reason of of(), without its words: for counting all columns of a database.
     *
     * @return array{code:string,class:?string}|null `class`: that of the first column the reason speaks of
     */
    public function first(int $id): ?array
    {
        $row = $this->rows[$id] ?? null;
        if ($row === null || self::isFlagged($row) || (string)($row->{ScanVerdict::REASON} ?? '') !== '') {
            return null;
        }
        $linked = ($this->linked ??= new LinkedColumns([$this->serviceId]))->sensitiveWith($id);
        if ($linked !== []) {
            return ['code' => self::LINKED, 'class' => $linked[0]->class];
        }
        foreach ($this->flagged[self::plain((string)$row->column_name)] ?? [] as $other) {
            if ($this->rows[$other]->table_name !== $row->table_name) {
                return ['code' => self::SAME_NAME, 'class' => $this->rows[$other]->class];
            }
        }
        $person = $this->people[(string)$row->table_name] ?? null;

        return $person === null || $row->source === 'admin' || $this->kind($row) === null ? null
            : ['code' => self::WITH_PERSON, 'class' => $this->rows[$person]->class];
    }

    private function kind(object $row): ?string
    {
        $name = self::words((string)$row->column_name);
        if (ColumnFormats::isDate($row->db_type)) {
            return preg_match(self::RECORD_DATES, $name) === 1 ? null : self::DATE;
        }
        if (preg_match('/^(?:bool|bit$|tinyint\(1\))/i', (string)$row->db_type) === 1) {
            return null;
        }
        if (preg_match(self::PLACES, $name) === 1) {
            return self::PLACE;
        }
        $key = $row->{ColumnFormats::KEY_KIND} ?? null;
        $isId = $key !== null || ColumnFormats::isKeyName((string)$row->column_name);
        if (!$isId) {
            return null;
        }
        // A key that points to a table without people (a status, a plan) says nothing about this one.
        $ref = $row->{ColumnFormats::KEY_REF} ?? null;
        $table = $ref === null ? null : substr((string)$ref, 0, (int)strrpos((string)$ref, '.'));

        return $table !== null && !isset($this->people[$table]) ? null : self::ID;
    }

    private static function isFlagged(object $row): bool
    {
        return $row->verdict !== 'clear';
    }

    /** "PostalCode" and "postal code" as "postal_code" */
    private static function words(string $name): string
    {
        $name = (string)preg_replace('/(?<=[\p{Ll}\p{N}])(?=\p{Lu})/u', '_', $name);

        return trim(mb_strtolower((string)preg_replace('/[^\p{L}\p{N}]+/u', '_', $name)), '_');
    }

    private static function plain(string $name): string
    {
        return mb_strtolower((string)preg_replace('/[^\p{L}\p{N}]+/u', '', $name));
    }

    /** @param list<object> $rows */
    private static function names(array $rows): string
    {
        $names = array_map(static fn (object $r): string => $r->table_name . '.' . $r->column_name, array_slice($rows, 0, 2));

        return implode(count($rows) === 2 ? ' and ' : ', ', $names) . (count($rows) > 2 ? ' and ' . (count($rows) - 2) . ' more' : '');
    }

    /** @param list<object> $rows */
    private static function judged(array $rows): string
    {
        $classes = array_values(array_unique(array_filter(array_map(static fn (object $r): ?string => Catalog::has($r->class) ? (string)$r->class : null, $rows))));
        $masked = array_filter($rows, static fn (object $r): bool => $r->verdict === 'masked') !== [];

        return (count($rows) === 1 ? 'is ' : 'are ') . ($masked ? 'masked' : 'to review') . (count($classes) === 1 ? ' as ' . Catalog::label($classes[0]) : '');
    }

    /** @param list<object> $rows */
    private static function say(string $code, ?string $what, string $text, array $rows): array
    {
        return ['code' => $code, 'what' => $what, 'text' => $text, 'columns' => array_map(static fn (object $r): array => [
            'table' => (string)$r->table_name, 'column' => (string)$r->column_name, 'verdict' => (string)$r->verdict, 'class' => Catalog::has($r->class) ? (string)$r->class : null,
        ], array_slice($rows, 0, self::MOST))];
    }
}
