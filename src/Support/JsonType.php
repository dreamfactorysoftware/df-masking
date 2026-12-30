<?php

namespace DreamFactory\Core\Masking\Support;

/**
 * What a program finds in the JSON of an answer: the kind of value a column has, as it is stored and
 * as it is masked. For whoever has to know whether a program can still read it.
 */
final class JsonType
{
    public const NUMBER = 'number';
    public const BOOLEAN = 'boolean';
    /** "2024-03-14", with or without a time. */
    public const DATE = 'date';
    public const DATETIME = 'datetime';
    /** "2024-03": ISO 8601, a date without its day. */
    public const YEAR_MONTH = 'year_month';
    /** "2024": ISO 8601, as text. */
    public const YEAR = 'year';
    public const TEXT = 'text';
    public const NULL = 'null';

    private function __construct()
    {
    }

    /** By the type the database has for a column. */
    public static function of(?string $dbType): string
    {
        $type = strtolower(trim((string)$dbType));

        return match (true) {
            preg_match('/^date\b(?!time)/', $type) === 1 => self::DATE,
            ColumnFormats::isDate($type) => self::DATETIME,
            preg_match('/^(?:bool|boolean|bit(?:\(1\))?$|tinyint\(1\))/', $type) === 1 => self::BOOLEAN,
            preg_match('/^(?:unsigned |tiny|small|medium|big)?(?:int(?:eger|[248])?|serial[248]?)\b/', $type) === 1,
            preg_match('/^(?:decimal|numeric|number|float[48]?|double|real|money|smallmoney)\b/', $type) === 1 => self::NUMBER,
            default => self::TEXT,
        };
    }

    /** Of a masked value, for a column whose stored values are $real. */
    public static function masked(string $real, ?string $format): string
    {
        $isText = !in_array($real, [self::NUMBER, self::BOOLEAN], true);

        return match (true) {
            $format === 'null' => self::NULL,
            $format === 'token' => self::TEXT,
            $format === ColumnFormats::NUMBER => $real === self::NUMBER ? self::NUMBER : self::TEXT,
            !$isText => self::NULL,
            $format === ColumnFormats::YEAR_MONTH => self::YEAR_MONTH,
            $format === ColumnFormats::YEAR_ISO => self::YEAR,
            default => self::TEXT,
        };
    }
}
