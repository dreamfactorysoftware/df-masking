<?php

namespace DreamFactory\Core\Masking\Tests\Unit\Platform;

use DreamFactory\Core\Masking\Resources\Handlers\CallersHandler;
use DreamFactory\Core\Masking\Tests\TestCase;
use Illuminate\Support\Facades\Schema;

/** `scripts` of callers/preview: what reads personal columns inside the server. */
final class ScriptReadsTest extends TestCase
{
    use ActsAsCaller;
    use CallersOfAnInstance;

    private function install(): void
    {
        $code = static function ($t): void {
            $t->text('content')->nullable();
            $t->integer('storage_service_id')->nullable();
            $t->string('storage_path')->nullable();
        };
        Schema::create('event_script', function ($t) use ($code) {
            $t->string('name');
            $t->boolean('is_active')->default(true);
            $code($t);
        });
        Schema::create('script_config', function ($t) use ($code) {
            $t->integer('service_id');
            $code($t);
        });
        Schema::create('scheduler_tasks', function ($t) {
            $t->increments('id');
            $t->string('name');
            $t->boolean('is_active')->default(true);
            $t->integer('service_id');
            $t->string('component')->nullable();
            $t->integer('verb_mask')->default(1);
            $t->integer('app_id')->nullable();
            $t->integer('user_id')->nullable();
        });
        Schema::create('api_builder_endpoint', function ($t) {
            $t->increments('id');
            $t->boolean('is_active')->default(true);
            foreach (['method', 'path', 'label', 'execution_plan'] as $name) {
                $t->text($name)->nullable();
            }
        });
    }

    private function scripts(array $payload = ['new_keys' => 'masked']): ?array
    {
        $this->forgetMemos();

        return (new CallersHandler())->preview($payload)['scripts'];
    }

    public function testOnlyWithNewKeys(): void
    {
        $this->assertSame(['known' => true, 'more' => 0, 'list' => []], $this->scripts());
        $this->assertNull($this->scripts(['changes' => [['kind' => 'key', 'id' => '4', 'values' => 'masked']]]));
    }

    public function testWhatNamesItsTables(): void
    {
        $this->install();
        $this->db()->table('event_script')->insert([
            ['name' => 'orders.create', 'content' => "platform.api.get('claims/_table/members?fields=ssn');", 'is_active' => true],
            ['name' => 'off', 'content' => "platform.api.get('claims/_table/members');", 'is_active' => false],
            ['name' => 'plans', 'content' => "platform.api.get('claims/_table/plans');", 'is_active' => true],
        ]);
        $this->db()->table('service')->insert(['id' => 2, 'name' => 'score', 'label' => 'Score', 'type' => 'nodejs']);
        $this->db()->table('script_config')->insert(['service_id' => 2, 'content' => 'platform.api.get("claims/_table/claims/" + id)']);
        $task = ['service_id' => 1, 'component' => '_table/members', 'verb_mask' => 1, 'app_id' => null, 'user_id' => null];
        $this->db()->table('scheduler_tasks')->insert([
            ['name' => 'Nightly'] + $task,
            ['name' => 'With a key', 'app_id' => 4] + $task,
            ['name' => 'Writes', 'verb_mask' => 2] + $task,
            ['name' => 'Runs the score', 'service_id' => 2, 'component' => ''] + $task,
        ]);
        $this->db()->table('api_builder_endpoint')->insert(['method' => 'GET', 'path' => '/people', 'label' => null, 'execution_plan' => json_encode([
            'steps' => [['type' => 'service_request', 'service' => 'claims', 'resource' => '_table/members/{path.id}', 'method' => 'GET']],
        ])]);

        $found = $this->scripts();
        $this->assertSame([true, 0], [$found['known'], $found['more']]);
        $this->assertSame([
            ['event_script', 'orders.create', 'caller', null, ['members']],
            ['script_service', 'score', 'caller', null, ['claims']],
            ['scheduled_task', 'Nightly', 'nobody', null, ['members']],
            ['scheduled_task', 'With a key', 'key', 'Dashboard', ['members']],
            ['api_endpoint', 'GET /people', 'caller', null, ['members']],
        ], array_map(static fn (array $s) => [$s['kind'], $s['name'], $s['runs_as'], $s['runs_as_name'], array_column($s['tables'], 'table')], $found['list']));
        $this->assertSame([['service' => 'claims', 'table' => 'members', 'columns' => 2, 'classes' => ['national_id', 'email']]], $found['list'][0]['tables']);
    }

    public function testWhatCannotBeTold(): void
    {
        $this->install();
        $script = static fn (string $name, string $content, array $more = []) => $more + ['name' => $name, 'content' => $content, 'storage_service_id' => null, 'storage_path' => null];
        $this->db()->table('event_script')->insert([
            $script('a', "platform.api.get('claims/_table/' + name); platform.api.get('claims/_table/members');"),
            $script('b', '$api->get($path);'),
            $script('c', '', ['storage_service_id' => 5, 'storage_path' => 'x.js']),
            $script('d', "platform.api.get('claims/_table/plans?related=members_by_plan_id');"),
            $script('e', "platform.api.get('claims/_proc/people');"),
            $script('f', "event.response.content.total = 1; platform.api.post('email', mail);"),
        ]);
        $found = $this->scripts();
        $this->assertFalse($found['known']);
        $this->assertSame([['a', 'dynamic', 1], ['b', 'dynamic', 0], ['c', 'stored_elsewhere', 0], ['d', 'related', 0], ['e', 'routine', 0]],
            array_map(static fn (array $s) => [$s['name'], $s['why'], count($s['tables'])], $found['list']));
    }
}
