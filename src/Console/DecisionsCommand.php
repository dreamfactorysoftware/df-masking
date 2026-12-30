<?php

namespace DreamFactory\Core\Masking\Console;

use DreamFactory\Core\Masking\Support\License;
use DreamFactory\Core\Masking\Support\RuleFeatures;
use Illuminate\Console\Command;

/**
 * php artisan masking:decisions: what has to happen at some time without anybody calling. Questions that wait are
 * brought to mind and end on their day, answers are asked for again, and hours of real values that are over are written
 * into the log (that they are over does not depend on it). Scheduled every five minutes while one of STEPS is there.
 */
class DecisionsCommand extends Command
{
    protected $signature = 'masking:decisions';

    protected $description = 'Data Masking: reminders of open questions, and hours of real values that are over.';

    /** Classes with a static run(): int, how many things were done, and a static available(). */
    public const STEPS = [
        'hours over' => 'DreamFactory\\Core\\Masking\\Callers\\Hours',
        'reminders' => 'DreamFactory\\Core\\Masking\\Decisions\\Reminders',
    ];

    /** @var array<string,string> */
    public static array $steps = self::STEPS;

    public function handle(): int
    {
        if (!License::isGold()) {
            return self::SUCCESS;
        }
        $failed = false;
        foreach (self::there() as $name => $class) {
            try {
                $done = $class::run();
                $this->info("$done $name.");
            } catch (\Throwable $e) { // one does not stop the other
                $failed = true;
                $this->error("$name: " . $e->getMessage());
            }
        }

        return $failed ? self::FAILURE : self::SUCCESS;
    }

    /** @return array<string,string> */
    public static function there(): array
    {
        return array_filter(self::$steps, static fn (string $class): bool => RuleFeatures::says($class));
    }
}
