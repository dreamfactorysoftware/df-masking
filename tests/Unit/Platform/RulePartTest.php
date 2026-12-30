<?php

namespace DreamFactory\Core\Masking\Tests\Unit\Platform;

use DreamFactory\Core\Components\InternalServiceRequest;
use DreamFactory\Core\Enums\LicenseLevel;
use DreamFactory\Core\Masking\Resources\DataDecision;
use DreamFactory\Core\Masking\Resources\DataSheet;
use DreamFactory\Core\Masking\ServiceProvider;
use DreamFactory\Core\Masking\Support\Activity;
use DreamFactory\Core\Masking\Support\License;
use DreamFactory\Core\Masking\Support\MaskingPart;
use DreamFactory\Core\Masking\Support\RuleFeatures;
use DreamFactory\Core\Masking\Support\Tables;
use DreamFactory\Core\Masking\Tests\TestCase;
use DreamFactory\Core\System\Components\RuleParts;
use DreamFactory\Core\System\Components\SystemResourceManager;
use DreamFactory\Core\System\Contracts\RulePart;

/** What Data Masking adds to the rules of a server: its resources, its features and its part of drafts and files. */
final class RulePartTest extends TestCase
{
    use ActsAsCaller;

    protected function setUp(): void
    {
        parent::setUp();
        $this->bootHarness();
        $this->db()->table('user')->insert([
            ['id' => 1, 'name' => 'Alex Admin', 'email' => 'k@example.com', 'is_sys_admin' => true],
            ['id' => 4, 'name' => 'App User', 'email' => 'u@example.com', 'is_sys_admin' => false],
        ]);
        $this->db()->table('role')->insert(['id' => 1, 'name' => 'support']);
        $this->actAs(1);
    }

    /** @return array{0:int,1:?string} status and context.code */
    private function call(string $class, string $verb, string $path = ''): array
    {
        $request = new InternalServiceRequest();
        $request->setMethod($verb);
        $request->setParameters([]);
        $request->setPayloadData(['token' => 'x']);
        $answer = (new $class(['name' => 'x']))->handleRequest($request, $path);

        return [$answer->getStatusCode(), $answer->getContent()['error']['context']['code'] ?? null];
    }

    public function testTheResourcesAreRegistered(): void
    {
        $df = new SystemResourceManager($this->app);
        ServiceProvider::addSystemResourceTypes($df);
        foreach (['data_sheet' => DataSheet::class, 'data_decision' => DataDecision::class] as $name => $class) {
            $this->assertSame($class, $df->getResourceType($name)?->getClassName());
            $this->assertSame(LicenseLevel::GOLD, $df->getResourceType($name)->subscriptionRequired());
        }
    }

    public function testNotSetUp(): void
    {
        foreach ([DataSheet::class, DataDecision::class] as $class) {
            if ($class::available()) {
                License::resolveUsing(static fn () => LicenseLevel::SILVER);
            }
            $this->actAs(1);
            $this->assertSame([404, 'not_set_up'], $this->call($class, 'GET'), $class);
            $this->actAs(1, true, 1); // an administrator with a role
            $this->assertSame([403, 'full_admins_only'], $this->call($class, 'GET'), $class);
            $this->actAs(4, false);
            $this->assertSame([403, 'full_admins_only'], $this->call($class, 'POST', 'yes'), $class);
        }
        $this->actAs(null);
        foreach (['open', 'answer'] as $path) {
            $this->assertSame([404, 'not_set_up'], $this->call(DataDecision::class, 'POST', $path), 'the token is enough');
        }
        $this->assertSame([403, 'full_admins_only'], $this->call(DataDecision::class, 'GET', 'open'));
        $this->assertSame([403, 'full_admins_only'], $this->call(DataSheet::class, 'POST', 'open'));
    }

    public function testFeaturesAreAskedOneByOne(): void
    {
        $this->assertTrue(RuleFeatures::says(self::class, 'yes'));
        $this->assertFalse(RuleFeatures::says(self::class, 'no'));
        $this->assertFalse(RuleFeatures::says(self::class, 'throws'));
        $this->assertFalse(RuleFeatures::says(self::class, 'missing'));
        $this->assertFalse(RuleFeatures::says('Not\\There'));
        $this->assertSame([], array_diff(RuleFeatures::all(), ['data_sheet', 'hold', 'caller_format', 'real_for_hours', 'decisions', 'config_masks', 'later_columns']));
    }

    public static function yes(): bool
    {
        return true;
    }

    public static function no(): bool
    {
        return false;
    }

    public static function throws(): bool
    {
        throw new \RuntimeException('no database');
    }

    public function testThePartIsFoundAndNeedsGold(): void
    {
        $part = new MaskingPart();
        $this->assertSame('data', $part->name());
        $this->app->tag([MaskingPart::class], RulePart::TAG);
        foreach ([RulePart::DRAFT, RulePart::KEY, RulePart::FILE] as $what) {
            $this->assertSame($part->offers($what), isset(RuleParts::offering($what)['data']), $what);
        }
        $this->assertFalse($part->offers('else'));
        License::resolveUsing(static fn () => LicenseLevel::SILVER);
        foreach ([RulePart::DRAFT, RulePart::KEY, RulePart::FILE] as $what) {
            $this->assertFalse($part->offers($what), $what);
        }
    }

    public function testAnAnswerIsLoggedInTheNameOfWhoGaveIt(): void
    {
        $this->assertSame(5, Activity::by('Anna Berg', static function (): int {
            Activity::log('access', 'Branch apps get real values');

            return 5;
        }));
        try {
            Activity::by('Carl Ode', static fn () => throw new \RuntimeException('stopped'));
        } catch (\RuntimeException) {
        }
        $this->assertNull(Activity::byName());
        Activity::log('access', 'Branch apps get masked values');
        [$answer, $change] = $this->db()->table(Tables::ACTIVITY)->orderBy('id')->get()->all();
        $this->assertSame(['Anna Berg', null, 'answer'], [$answer->actor, $answer->actor_id, json_decode($answer->meta, true)['origin']]);
        $this->assertSame(['User 1', 1], [$change->actor, (int)$change->actor_id]);
        $this->assertNotSame('answer', json_decode($change->meta, true)['origin']);
    }
}
