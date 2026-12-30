<?php

declare(strict_types=1);

namespace DreamFactory\Core\Masking\Tests\Unit\Masking;

use DreamFactory\Core\Masking\Masking\StandInNumber;
use PHPUnit\Framework\TestCase;

final class StandInNumberTest extends TestCase
{
    public function testTheNumberFitsWhereTheValueFits(): void
    {
        $n = new StandInNumber(str_repeat("\x01", 32));
        foreach ([[1, 32767], [32768, 2147483647], [2147483648, 9007199254740991], [9007199254740992, PHP_INT_MAX]] as [$low, $high]) {
            foreach ([$low, $low + 1, intdiv($low, 2) + intdiv($high, 2), $high - 1, $high] as $value) {
                $number = $n->of($value);
                $this->assertLessThanOrEqual(-$low, $number, (string)$value);
                $this->assertGreaterThanOrEqual(-$high, $number, (string)$value);
            }
        }
    }

    public function testEveryValueHasItsOwn(): void
    {
        $n = new StandInNumber(str_repeat("\x01", 32));
        $all = [];
        for ($i = 1; $i <= 32767; $i++) {
            $all[$n->of($i)] = true;
        }
        $this->assertCount(32767, $all);
    }

    public function testItDependsOnTheKeyAndNothingElse(): void
    {
        $a = new StandInNumber(str_repeat("\x01", 32));
        $a->of(5);
        $this->assertSame((new StandInNumber(str_repeat("\x01", 32)))->of(884213), $a->of(884213));
        $same = 0;
        $b = new StandInNumber(str_repeat("\x02", 32));
        for ($i = 100000; $i < 101000; $i++) {
            $same += (int)($a->of($i) === $b->of($i));
        }
        $this->assertLessThan(3, $same);
    }

    public function testMaskingTwiceAndValuesWithoutANumber(): void
    {
        $n = new StandInNumber(str_repeat("\x01", 32));
        $this->assertSame([null, null], [$n->of(0), $n->of(-7)]);
        $this->assertSame($n->of(884213), $n->of($n->of(884213)));
    }
}
