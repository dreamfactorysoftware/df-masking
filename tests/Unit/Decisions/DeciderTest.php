<?php

namespace DreamFactory\Core\Masking\Tests\Unit\Decisions;

use DreamFactory\Core\Masking\Decisions\Deciders;
use DreamFactory\Core\Masking\Decisions\Gone;
use DreamFactory\Core\Masking\Decisions\Questions;
use DreamFactory\Core\Masking\Decisions\YesRecords;
use DreamFactory\Core\Masking\Resources\DataDecision;
use DreamFactory\Core\Masking\Support\RuleFeatures;
use DreamFactory\Core\Masking\Support\Tables;
use DreamFactory\Core\Masking\Tests\TestCase;
use DreamFactory\Core\System\Components\Contacts;

/** Who decides about an API. */
final class DeciderTest extends TestCase
{
    use PeopleWhoDecide;

    public function testNamedByTheSuperAdmin(): void
    {
        $named = Deciders::name(['service' => 'claims', 'contact_ids' => [6, 3, 6]]);
        $this->assertSame(['claims', [['contact_id' => 3, 'name' => 'Anna Berg', 'deputy' => 'Carl Ode'], ['contact_id' => 6, 'name' => 'Eva Lund', 'deputy' => null]]], [$named['service'], $named['deciders']]);
        $this->assertSame([['service' => 'claims', 'deciders' => $named['deciders']]], Questions::listed([])['deciders']);
        $this->notSuper();
        $this->assertSame([403, 'super_admin'], array_slice($this->refused(static fn () => Deciders::name(['service' => 'claims', 'contact_ids' => []])), 0, 2));
        $this->actAs(1);
        $this->assertSame([], Deciders::name(['service' => 'claims', 'contact_ids' => []])['deciders']);
    }

    public function testWhatIsWrong(): void
    {
        foreach ([
            [404, 'service', ['service' => 'nothing', 'contact_ids' => []]], [400, 'service', ['contact_ids' => []]], [400, 'contact_ids', ['service' => 'claims']],
            [400, 'contact_ids', ['service' => 'claims', 'contact_ids' => ['3']]], [404, 'contact', ['service' => 'claims', 'contact_ids' => [3, 77]]],
        ] as [$status, $code, $given]) {
            $this->assertSame([$status, $code], array_slice($this->refused(static fn () => Deciders::name($given)), 0, 2));
        }
        $this->assertSame([3], $this->db()->table(Tables::DECIDER)->pluck('contact_id')->all(), 'nothing changed');
    }

    /** Somebody who decides or has an open question is not removed from the contacts. */
    public function testAContactInUse(): void
    {
        $asked = $this->ask([self::email()]);
        $this->assertSame(['decider' => [1], 'question' => [$asked['id']]], Contacts::uses(3));
        Questions::withdraw($asked['id']);
        Deciders::name(['service' => 'claims', 'contact_ids' => []]);
        $this->assertSame([], Contacts::uses(3));

        Deciders::name(['service' => 'claims', 'contact_ids' => [3]]);
        $asked = $this->ask([self::email()]);
        Deciders::name(['service' => 'claims', 'contact_ids' => []]);
        $this->assertSame(['question' => [$asked['id']]], Contacts::uses(3));
        $this->db()->table(Tables::QUESTION)->where('id', $asked['id'])->update(['answer_by' => '2020-01-01 00:00:00']);
        $this->assertSame([], Contacts::uses(3), 'its day is over, whether or not the scheduler has seen it');
    }

    public function testAnApiThatIsDeleted(): void
    {
        $asked = $this->ask([self::email()]);
        YesRecords::make(['who' => 'role:3', 'service' => 'claims', 'kind' => 'email', 'answer' => 'real', 'why' => 'Its task']);
        Gone::role(3);
        $this->assertSame(0, YesRecords::open()->count());
        Gone::service(1);
        $this->assertSame([0, 'withdrawn', 1], [$this->db()->table(Tables::DECIDER)->count(), Questions::row($asked['id'])->state, $this->db()->table(Tables::YES)->count()]);
    }

    public function testItIsThereWithItsTables(): void
    {
        $this->assertTrue(DataDecision::available());
        $this->assertContains('decisions', RuleFeatures::all());
        $migration = require dirname(__DIR__, 3) . '/database/migrations/2026_12_29_000002_dm_decisions.php';
        $migration->up();
        $migration->down();
        $migration->down();
        $this->assertFalse(DataDecision::available());
        $this->assertNotContains('decisions', RuleFeatures::all());
        Gone::service(1); // nothing to do, and no error
        $migration->up();
        $this->assertTrue(DataDecision::available());
    }
}
