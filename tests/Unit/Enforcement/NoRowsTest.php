<?php

declare(strict_types=1);

namespace DreamFactory\Core\Masking\Tests\Unit\Enforcement;

use DreamFactory\Core\Exceptions\NotFoundException;
use DreamFactory\Core\Masking\Enforcement\AnsweredFields;
use DreamFactory\Core\Masking\Enforcement\NoRows;
use DreamFactory\Core\Masking\Support\Settings;
use DreamFactory\Core\Utility\ServiceResponse;
use Illuminate\Http\Request;

/** What a request log is told about an empty answer: the covered columns its filter or a link used. */
final class NoRowsTest extends EnforcementHarness
{
    use SetsCallerColumns;

    private const EMPTY = ['resource' => []];

    /** What the request has after a read of a table, answered with $content. */
    private function noted(array $params, mixed $content, string $path = 'cases', int $status = 200): ?array
    {
        $this->app->instance('request', Request::create('/api/v2/crm/_table/' . $path));
        $this->asRole(1);
        $this->tableFlow($this->request('GET', $params), new ServiceResponse($content, null, $status), $path);

        return $this->told();
    }

    private function told(): ?array
    {
        AnsweredFields::publish();

        return $this->app['request']->attributes->get(NoRows::ATTRIBUTE);
    }

    private function hold(): void
    {
        $this->set('role:1', ['cases.score' => ['held'], 'cases.misc' => ['held']]);
        Settings::set('mode', 'on');
    }

    public function testAConditionThatWasNotWorkedOut(): void
    {
        $this->hold();
        $expected = ['filter' => ['score'], 'compared' => [], 'link' => []];

        $this->assertSame($expected, $this->noted(['filter' => 'score > 40'], self::EMPTY));
        $this->assertSame($expected, $this->noted(['filter' => "(open = 'yes') AND (score > 40)"], self::EMPTY + ['meta' => ['count' => 0]]));
        $this->assertSame($expected, $this->noted(['filter' => 'score > 40', 'count_only' => true], 0));
        $this->assertSame(['score', 'misc'], $this->noted(['filter' => "(score > 40) OR (misc = 'blue')"], self::EMPTY)['filter']);
    }

    public function testNothingToSay(): void
    {
        $this->hold();
        $this->assertNull($this->noted(['filter' => "(open = 'yes') OR (score > 40)"], ['resource' => [self::one()]]), 'rows came');
        $this->assertNull($this->noted(['filter' => "open = 'no'"], self::EMPTY), 'no covered column');
        $this->assertNull($this->noted(['order' => 'score'], self::EMPTY), 'sorting leaves nothing out');
        $this->assertNull($this->noted(['filter' => 'score IS NULL'], self::EMPTY), 'whether there is a value is answered');
        $this->assertNull($this->noted(['filter' => 'score > 40'], ['error' => ['code' => 500]], 'cases', 500), 'it failed for another reason');
    }

    public function testValuesStayOut(): void
    {
        $this->hold();
        $this->assertStringNotContainsString('blue', (string)json_encode($this->noted(['filter' => "misc = 'blue file'"], self::EMPTY)));
    }

    /** Names and addresses are compared with what is stored, while the caller sees another value. */
    public function testAConditionThatWasCompared(): void
    {
        Settings::set('mode', 'on');
        $this->assertSame(
            ['filter' => [], 'compared' => ['email'], 'link' => []],
            $this->noted(['filter' => "email = 'j***@x.io'"], self::EMPTY, 'customers')
        );
        $this->assertSame(
            ['filter' => ['ssn'], 'compared' => ['email'], 'link' => []],
            $this->noted(['filter' => "(email = 'jane@x.io') AND (ssn = '1')"], self::EMPTY, 'customers')
        );
        $this->assertNull($this->noted(['filter' => "email = 'jane@x.io'"], ['resource' => [$this->record()]], 'customers'));
    }

    public function testARecordAskedForByACoveredKey(): void
    {
        $this->set('role:1', ['cases.id' => ['held']]);
        Settings::set('mode', 'on');
        $this->app->instance('request', Request::create('/api/v2/crm/_table/cases/5'));
        $this->asRole(1);
        $request = $this->request('GET');
        try {
            $this->tableFlow($request, null, 'cases/5');
            $this->fail('no record');
        } catch (NotFoundException $e) {
        }
        // DreamFactory fires the events of the answer for errors too.
        foreach (['onPostProcess' => \DreamFactory\Core\Events\PostProcessApiEvent::class, 'onFinal' => \DreamFactory\Core\Events\ApiEvent::class] as $on => $event) {
            $response = new ServiceResponse(['error' => ['code' => 404, 'message' => $e->getMessage()]], null, 404);
            $this->listener->$on(new $event('crm._table.cases.{id}', $request, $response, '5'));
        }
        $this->assertSame(['filter' => ['id'], 'compared' => [], 'link' => []], $this->told());
        $this->assertNull($this->app['request']->attributes->get(AnsweredFields::ATTRIBUTE), 'an error holds no fields');
    }

    private function visits(): void
    {
        $this->defineTable('visits', [
            ['id', 'id', 'clear', null, null, ['is_primary_key' => true]],
            ['case_id', 'integer', 'clear', null, null],
        ], [['name' => 'cases_by_case_id', 'type' => 'belongs_to', 'field' => ['case_id'], 'ref_service_id' => 10, 'ref_table' => 'cases', 'ref_field' => ['id']]]);
        $this->changed();
    }

    public function testRelatedRecordsThatWereNotLookedFor(): void
    {
        $this->visits();
        $this->set('role:1', ['cases.id' => ['held']]);
        Settings::set('mode', 'on');
        $this->app->instance('request', Request::create('/api/v2/crm/_table/visits'));
        $this->asRole(1);
        $read = function (array $visit, bool $inner = true): ?array {
            $request = $this->request('GET', ['related' => 'cases_by_case_id']);
            $this->listener->onPreProcess(new \DreamFactory\Core\Events\PreProcessApiEvent('crm._table.visits', $request, $none, 'visits'));
            if ($inner) {
                // DreamFactory reads the related records with a request of its own.
                $this->tableFlow($this->request('GET', ['filter' => 'id = 5']), new ServiceResponse(self::EMPTY), 'cases');
            }
            $this->tableFlow($request, new ServiceResponse(['resource' => [$visit]]), 'visits');

            return $this->told();
        };
        $this->assertSame(
            ['filter' => [], 'compared' => [], 'link' => [['related' => 'cases_by_case_id', 'column' => 'id']]],
            $read(['id' => 1, 'case_id' => 5, 'cases_by_case_id' => null])
        );
        $this->app->instance('request', Request::create('/api/v2/crm/_table/visits'));
        $this->assertNull($read(['id' => 1, 'case_id' => null, 'cases_by_case_id' => null], false), 'there was nothing to look for');
    }

    public function testRelatedRecordsThatWereNotSent(): void
    {
        $this->visits();
        $this->set('role:1', ['visits.case_id' => ['held']]);
        Settings::set('mode', 'on');
        $visit = ['id' => 1, 'case_id' => 5, 'cases_by_case_id' => ['id' => 5, 'open' => 'yes']];
        $this->assertSame(
            [['related' => 'cases_by_case_id', 'column' => 'case_id']],
            $this->noted(['related' => 'cases_by_case_id'], ['resource' => [$visit]], 'visits')['link']
        );
        $this->assertNull($this->noted(['related' => 'cases_by_case_id'], ['resource' => [['cases_by_case_id' => null] + $visit]], 'visits'));
    }
}
