<?php

namespace DreamFactory\Core\Masking\Tests\Unit\Decisions;

use DreamFactory\Core\Enums\LicenseLevel;
use DreamFactory\Core\Masking\Console\DecisionsCommand;
use DreamFactory\Core\Masking\Support\License;
use DreamFactory\Core\Masking\Tests\TestCase;
use Symfony\Component\Console\Tester\CommandTester;

/** masking:decisions runs what is there, one after the other. */
final class DecisionsCommandTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        $this->bootHarness();
    }

    protected function tearDown(): void
    {
        DecisionsCommand::$steps = DecisionsCommand::STEPS;
        parent::tearDown();
    }

    private function execute(): CommandTester
    {
        $app = new class extends \Illuminate\Container\Container {
            public function runningUnitTests(): bool
            {
                return true;
            }
        };
        $command = new DecisionsCommand();
        $command->setLaravel($app);
        $tester = new CommandTester($command);
        $tester->execute([]);

        return $tester;
    }

    public function testOneThatFailsDoesNotStopTheNext(): void
    {
        DecisionsCommand::$steps = ['broken' => BrokenStep::class, 'reminders' => WorkingStep::class, 'missing' => 'Not\\There'];
        $this->assertSame(['broken', 'reminders'], array_keys(DecisionsCommand::there()));
        WorkingStep::$ran = 0;
        $tester = $this->execute();
        $this->assertSame([1, 1], [$tester->getStatusCode(), WorkingStep::$ran]);
        $this->assertStringContainsString('3 reminders.', $tester->getDisplay());
        $this->assertStringContainsString('broken: no table', $tester->getDisplay());
    }

    public function testNothingWithoutGold(): void
    {
        DecisionsCommand::$steps = ['reminders' => WorkingStep::class];
        WorkingStep::$ran = 0;
        License::resolveUsing(static fn () => LicenseLevel::SILVER);
        $this->assertSame([0, 0], [$this->execute()->getStatusCode(), WorkingStep::$ran]);
    }
}

final class WorkingStep
{
    public static int $ran = 0;

    public static function available(): bool
    {
        return true;
    }

    public static function run(): int
    {
        self::$ran++;

        return 3;
    }
}

final class BrokenStep
{
    public static function available(): bool
    {
        return true;
    }

    public static function run(): int
    {
        throw new \RuntimeException('no table');
    }
}
