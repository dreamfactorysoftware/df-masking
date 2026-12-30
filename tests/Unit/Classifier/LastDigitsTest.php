<?php

namespace DreamFactory\Core\Masking\Tests\Unit\Classifier;

use DreamFactory\Core\Masking\Classifier\ColumnMeta;
use DreamFactory\Core\Masking\Classifier\Engine;
use DreamFactory\Core\Masking\Classifier\Evidence;
use DreamFactory\Core\Masking\Classifier\NameOnly;
use DreamFactory\Core\Masking\Classifier\Ruleset;
use DreamFactory\Core\Masking\Classifier\TableMeta;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/** Columns that hold the last four digits of an identifier, by name and by values. */
final class LastDigitsTest extends TestCase
{
    /** @return array verdict of one column with sixty values */
    private static function verdict(string $column, string $type, ?int $size, \Closure $value, ?string $comment = null): array
    {
        $rows = [];
        for ($i = 0; $i < 60; $i++) {
            $rows[] = [$column => $value($i)];
        }
        $table = new TableMeta('', 'party', 'party', 'table', [new ColumnMeta($column, $type, $type, $size, false, false, null, false, $comment)]);

        return Ruleset::engine('2026-12-29')->classifyDatabase([$table], static fn (): array => ['rows' => $rows, 'ordered' => true, 'error' => null], Engine::MODE_HYBRID)["party.$column"];
    }

    private static function four(int $i): string
    {
        return sprintf('%04d', ($i * 7919 + 13) % 10000);
    }

    public static function names(): array
    {
        return [
            ['ssn_last4', 'string', 4, 'enforce', 'national_id'],
            ['ssn_last4', 'integer', null, 'enforce', 'national_id'],
            ['last4_ssn', 'string', 4, 'enforce', 'national_id'],
            ['ssn4', 'string', 4, 'enforce', 'national_id'],
            ['ssnlast4', 'string', 4, 'enforce', 'national_id'],
            ['SsnLastFour', 'string', 4, 'enforce', 'national_id'],
            ['social_security_number_last_4', 'string', 4, 'enforce', 'national_id'],
            ['tin_last_four', 'string', 4, 'enforce', 'tax_id'],
            ['tax_id_last_4_digits', 'string', 4, 'enforce', 'tax_id'],
            ['passport_last4', 'string', 4, 'enforce', 'passport_number'],
            ['dl_no_last4', 'string', 4, 'enforce', 'drivers_license'],
            ['card_last4', 'string', 4, 'review', 'card_number'],
            ['credit_card_last4', 'smallint', null, 'review', 'card_number'],
            ['cardlast4', 'string', 4, 'review', 'card_number'],
            ['acct_last4', 'string', 4, 'review', 'bank_account'],
            ['last_4_of_bank_account', 'string', 4, 'review', 'bank_account'],
        ];
    }

    #[DataProvider('names')]
    public function testItIsAPartOfTheIdentifier(string $column, string $type, ?int $size, string $verdict, string $class): void
    {
        $v = self::verdict($column, $type, $size, self::four(...));
        $this->assertSame([$verdict, $class], [$v['verdict'], $v['class']]);
        $name = NameOnly::classify('party', $column, $size === null ? $type : "varchar($size)");
        $this->assertSame([Evidence::verdict($verdict), $class], [$name['verdict'], $name['class']], 'before a scan has read values');
    }

    public function testTheReasonIsSaid(): void
    {
        $lines = Evidence::fromEngine(self::verdict('ssn_last4', 'string', 4, self::four(...)), false, Ruleset::pack())['evidence']['lines'];
        $this->assertSame(['Column name "ssn_last4" says the last four digits', '60 of 60 values are four digits'], array_slice(array_column($lines, 'text'), 0, 2));
    }

    public function testDigitsBehindAMaskFit(): void
    {
        $this->assertSame('enforce', self::verdict('ssn_last4', 'string', 11, static fn (int $i): string => '***-**-' . self::four($i))['verdict']);
    }

    public function testAWholeIdentifierUnderSuchANameFits(): void
    {
        $this->assertSame('enforce', self::verdict('ssn_4', 'string', 11, static fn (int $i): string => sprintf('%03d-%02d-%04d', 100 + $i, 10 + $i, 1000 + $i))['verdict']);
    }

    public function testValuesThatAreNoDigitsSpeakAgainstIt(): void
    {
        foreach (['card_last4', 'acct_last4'] as $column) {
            $this->assertSame('clear', self::verdict($column, 'string', 20, static fn (int $i): string => $i % 2 ? 'Y' : 'N')['verdict'], $column);
        }
    }

    public function testAFlagAboutThemIsNone(): void
    {
        $this->assertSame('clear', self::verdict('ssn_last4_verified', 'string', 1, static fn (int $i): string => $i % 2 ? 'Y' : 'N')['verdict']);
    }

    public function testTheCommentOfAColumn(): void
    {
        $v = self::verdict('tail', 'string', 4, self::four(...), 'Last 4 digits of the SSN');
        $this->assertSame(['review', 'national_id'], [$v['verdict'], $v['class']]);
    }

    public static function others(): array
    {
        return [['last_4_weeks'], ['last4_orders'], ['last_4_accounts'], ['account_last_4_months'], ['card_last_4_weeks'], ['tax_last_4_years'], ['tax_year'], ['year4'], ['tin_can_last_4'], ['last4'],
            ['loyalty_card_last4']];
    }

    #[DataProvider('others')]
    public function testOtherColumnsStayAsTheyAre(string $column): void
    {
        foreach ([self::four(...), static fn (int $i): string => (string)(1990 + $i % 36)] as $value) {
            $this->assertSame('clear', self::verdict($column, 'integer', null, $value)['verdict']);
        }
    }

    public function testZipPlusFourIsAPostalCode(): void
    {
        foreach (['zip4', 'zip_plus4'] as $column) {
            $this->assertSame('postal_code', self::verdict($column, 'string', 4, self::four(...))['class'], $column);
        }
    }
}
