<?php

declare(strict_types=1);

namespace DreamFactory\Core\Masking\Tests\Unit\Enforcement;

use DreamFactory\Core\Masking\Support\ColumnFormats;
use DreamFactory\Core\Masking\Support\Settings;
use DreamFactory\Core\Masking\Support\Tables;
use DreamFactory\Core\Utility\ServiceResponse;

/** Data calls of a caller that gets a masked column in a format of its own. */
final class CallerFormatTest extends EnforcementHarness
{
    use SetsCallerColumns;

    private const MONTH = ['cases.born' => ['masked', null, 'year_month']];

    private function born(): mixed
    {
        return $this->got()['born'];
    }

    private function general(): string
    {
        $this->asRole(2);
        Settings::set('mode', 'on');
        $value = $this->born();
        $this->assertNotContains($value, ['1984-03', '1984-03-12']);

        return $value;
    }

    public function testOnlyThisCallerGetsTheMonth(): void
    {
        $general = $this->general();
        $this->set('role:1', self::MONTH);
        foreach (['off', 'preview', 'on'] as $mode) {
            Settings::set('mode', $mode);
            $this->asRole(1);
            $this->assertSame('1984-03', $this->born(), $mode);
            $this->asRole(2);
            $this->assertSame($mode === 'on' ? $general : '1984-03-12', $this->born());
        }
    }

    public function testWhatIsSentBackIsNotWritten(): void
    {
        $this->set('role:1', self::MONTH);
        $this->asRole(1);
        $request = $this->request('PATCH', [], ['resource' => [['id' => 5, 'born' => '1984-03', 'open' => 'no']]]);
        $this->tableFlow($request, null, 'cases');
        $this->assertSame([['id' => 5, 'open' => 'no']], $request->getPayloadData()['resource']);
        $request = $this->request('GET', ['order' => 'born', 'filter' => "born > '1980-01-01'"]);
        $this->tableFlow($request, null, 'cases');
        $this->assertNull($request->getParameter('order'));
        $this->assertStringNotContainsString('1980', (string)$request->getParameter('filter'));
    }

    public function testAnAiSessionGetsWhatItHadAndNeverMoreThanTheRole(): void
    {
        $general = $this->general();
        $this->set('role:1', self::MONTH);
        $this->asRole(1);
        $this->asAiSession('/api/v2/crm/_table/cases');
        $this->assertSame($general, $this->born());

        $this->db()->table(Tables::CALLER_COLUMN)->delete();
        $this->set('role:1', ['cases.born' => ['masked', null, 'redact']]);
        $this->set('role:1:ai', self::MONTH);
        $this->asRole(1);
        $this->asAiSession('/api/v2/crm/_table/cases');
        $this->assertStringNotContainsString('1984', (string)$this->born());

        // Where AI sessions get what the role gets.
        $this->db()->table(Tables::CALLER_COLUMN)->delete();
        $this->set('role:1', self::MONTH);
        Settings::set('ai', 'same_as_admins');
        $this->asRole(1);
        $this->asAiSession('/api/v2/crm/_table/cases');
        $this->assertSame('1984-03', $this->born());
    }

    public function testAFormatTheColumnCannotHaveAnyMoreIsLeftOut(): void
    {
        $this->set('role:1', self::MONTH);
        $this->decide('born', ['db_type' => 'varchar(20)']);
        $this->asRole(1);
        $this->assertNotSame('1984-03', $this->born());
        $this->assertNotSame('1984-03-12', $this->born());
    }

    public function testNewKeys(): void
    {
        $general = $this->general();
        $this->set('new', self::MONTH);
        $this->set('role:1', ['cases.born' => ['masked']]);
        $this->asRole(2);
        $this->assertSame('1984-03', $this->born());
        $this->asRole(1);
        $this->assertSame($general, $this->born());
    }

    public function testRoutinesShowNoMoreThanEitherTable(): void
    {
        $this->set('role:1', self::MONTH);
        $this->asRole(1);
        $call = fn (): mixed => $this->tableFlow($this->request('GET'), new ServiceResponse([self::one()]), 'find_cases', '_proc', '{procedure_name}')->getContent()[0]['born'];
        $this->assertSame('1984-03', $call());
        $this->defineTable('people', [['born', 'date', 'masked', 'date_of_birth', 'quasi']]);
        $this->db()->table(Tables::COLUMN)->where('table_name', 'people')->update(['db_type' => 'date']);
        $this->changed();
        $this->asRole(1);
        $this->assertNotSame('1984-03', $call());
    }

    public function testWhichOfTwoFormatsShowsLess(): void
    {
        foreach ([
            ['year_month', 'year', 'year'], ['year_iso', 'year_month', 'year_iso'], ['redact', 'last4', 'redact'], ['initial', 'null', 'null'],
            ['last4', 'initial', 'redact'], ['last4', 'year_month', 'redact'], ['token', 'number', 'token'], ['span', 'span', 'span'], ['held', 'span', 'held'],
        ] as [$a, $b, $less]) {
            $this->assertSame($less, ColumnFormats::lessOf($a, $b), "$a, $b");
        }
    }
}
