<?php

namespace DreamFactory\Core\Masking\Tests\Unit\Scanner;

use DreamFactory\Core\Masking\Scanner\Services;
use DreamFactory\Core\Masking\Tests\TestCase;

/** Databases that charge per use are classified from names, never from sampled rows, unless asked for. */
class CostBearingTest extends TestCase
{
    /** @dataProvider types */
    public function testByTypeOrDriver(string $driver, string $type, bool $charged): void
    {
        $this->assertSame($charged, Services::isCostBearing($driver, $type));
    }

    public static function types(): array
    {
        return [
            ['snowflake', 'snowflake', true],
            ['pgsql', 'aws_redshift_db', true],
            ['sqlsrv', 'synapse', true],
            ['x', 'Athena', true],
            ['mysql', 'mysql', false],
            ['pgsql', 'pgsql', false],
        ];
    }
}
