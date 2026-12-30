<?php

namespace DreamFactory\Core\Masking\Support;

/**
 * Why a column is masked or to review, in a few words a person can follow: "looks like a date of
 * service". One reason per column; the evidence has the points behind it. `code` names the reason for
 * a translated interface, `by` says what it comes from: the name of the column, its values, both, a
 * detection rule, or a person.
 *
 * Works on what a scan stored: names, types, counts. Never on a value.
 */
final class Why
{
    public const NAME = 'name';
    public const VALUES = 'values';
    public const BOTH = 'both';
    public const RULE = 'rule';
    public const PERSON = 'person';

    private const HEALTH = 'special_category';

    private const TEXT = [
        'credential' => 'looks like a password or a secret',
        'card_number' => 'looks like a payment card number',
        'card_security' => 'looks like the security code of a payment card',
        'bank_account' => 'looks like a bank account number',
        'national_id' => 'looks like a national id, such as a social security number',
        'tax_id' => 'looks like a tax number',
        'passport_number' => 'looks like a passport number',
        'drivers_license' => "looks like a driver's license number",
        'special_category' => 'looks like health data or other sensitive facts about a person',
        'email' => 'looks like an email address',
        'phone' => 'looks like a phone number',
        'person_name' => 'looks like the name of a person',
        'street_address' => 'looks like a street address',
        'date_of_birth' => 'looks like a date of birth',
        'ip_address' => 'looks like an IP address',
        'username' => 'looks like a user name',
        'geo_precise' => 'looks like an exact location',
        'postal_code' => 'looks like a postal code',
        'gender' => 'looks like a gender',
        'age' => 'looks like an age',
        'card_expiry' => 'looks like the expiry date of a payment card',
        'financial_personal' => 'looks like the income of a person',
        'free_text_pii' => 'free text that may hold personal data',
        // Health data by what the column is, the first that fits.
        'date_of_service' => 'looks like a date of service',
        'health_date' => 'a date in a table with health data',
        'health_id' => 'the id of a person or a record in a table with health data',
        'health_code' => 'looks like a code for a diagnosis, a treatment or a decision about one',
        'health_table' => 'looks like health data, by the table it is in',
    ];

    private const DATE_NAMES = '/(?:^|_)(?:date|day|dt|dos|datum|fecha|on|at)(?:_|$)/';
    private const SERVICE_NAMES = '/(?:^|_)(?:dos|service|visit|encounter|admission|admitted|admit|discharge|discharged|appointment|treatment|procedure|surgery|exam|fill|filled|dispensed)(?:_|$)/';
    private const CODE_NAMES = '/(?:^|_)(?:code|codes|icd|icd9|icd10|cpt|hcpcs|drg|ndc|cdt|loinc|snomed)(?:_|$)/';

    private function __construct()
    {
    }

    /**
     * @param object $row a dm_column row
     * @param list<array{points:int,kind:string,text:string}> $lines its evidence
     * @return array{code:string,text:string,by:string}|null null for a column that comes as it is stored
     */
    public static function of(object $row, array $lines): ?array
    {
        $class = Catalog::has($row->class) ? (string)$row->class : null;
        if ($row->verdict === 'clear' || $class === null) {
            return null;
        }
        if ($row->source === 'admin') {
            $who = trim((string)($row->decided_by ?? ''));

            return ['code' => self::PERSON, 'text' => 'chosen by ' . ($who === '' ? 'an administrator' : $who), 'by' => self::PERSON];
        }
        if (in_array($row->source, ['rule', 'baseline'], true)) {
            return ['code' => self::RULE, 'text' => $row->source === 'rule' ? 'matches a detection rule' : 'matches a detection rule of a compliance baseline', 'by' => self::RULE];
        }
        $name = $values = $beside = false;
        foreach ($lines as $line) {
            $name = $name || $line['kind'] === 'name' && $line['points'] > 0;
            $values = $values || in_array($line['kind'], ['values', 'text'], true) && $line['points'] > 0;
            $beside = $beside || str_ends_with($line['text'], 'next to other health data');
        }
        $code = $class === self::HEALTH ? self::health($row, $beside) : $class;

        return ['code' => $code, 'text' => self::TEXT[$code] ?? 'looks like ' . Catalog::label($class), 'by' => $values ? ($name ? self::BOTH : self::VALUES) : self::NAME];
    }

    private static function health(object $row, bool $beside): string
    {
        $name = trim(strtolower((string)preg_replace(['/(?<=[a-z0-9])(?=[A-Z])/', '/[^A-Za-z0-9]+/'], '_', (string)$row->column_name)), '_');
        $date = ColumnFormats::isDate($row->db_type ?? null) || preg_match(self::DATE_NAMES, $name) === 1;

        return match (true) {
            $date && preg_match(self::SERVICE_NAMES, $name) === 1 => 'date_of_service',
            $date => 'health_date',
            ($row->{ColumnFormats::KEY_KIND} ?? null) !== null, ColumnFormats::isKeyName((string)$row->column_name) => 'health_id',
            preg_match(self::CODE_NAMES, $name) === 1 => 'health_code',
            $beside => 'health_table',
            default => self::HEALTH,
        };
    }
}
