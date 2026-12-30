<?php

declare(strict_types=1);

namespace DreamFactory\Core\Masking\Tests\Unit\Enforcement;

use DreamFactory\Core\Exceptions\BadRequestException;
use DreamFactory\Core\Exceptions\NotFoundException;
use DreamFactory\Core\Masking\Enforcement\AnsweredFields;
use DreamFactory\Core\Masking\Enforcement\Listener;
use DreamFactory\Core\Masking\Masking\Masker;
use DreamFactory\Core\Masking\Support\CallerColumns;
use DreamFactory\Core\Masking\Support\Settings;
use DreamFactory\Core\Masking\Support\Tables;
use DreamFactory\Core\Utility\ServiceResponse;
use Illuminate\Http\Request;

/** Data calls of a caller for whom columns are held that nobody has decided about. */
final class HeldColumnsTest extends EnforcementHarness
{
    use SetsCallerColumns;

    private const HELD = ['cases.misc' => ['held'], 'cases.score' => ['held'], 'cases.seen' => ['held'], 'cases.note' => ['held']];

    public function testNothingOfTheColumnComesInAnyMode(): void
    {
        $this->set('role:1', self::HELD);
        foreach (['off', 'preview', 'on'] as $mode) {
            Settings::set('mode', $mode);
            $this->asRole(1);
            $answer = $this->answer();
            $row = $answer->getContent()['resource'][0];
            $this->assertSame(['id' => 5, 'misc' => '***', 'score' => null, 'seen' => null, 'note' => '***'], array_diff_key($row, ['born' => 1, 'open' => 1]), $mode);
            $this->assertSame('yes', $row['open']);
            $this->assertStringContainsString('misc', $answer->getHeaders()[Listener::HEADER_MASKED_FIELDS]);
            $this->asRole(2);
            $this->assertSame('blue file', $this->got()['misc']);
        }
    }

    /** Chosen for this caller, it stays so whatever is decided about the column. */
    public function testNothingOnPurposeInAnyModeAndWithAnyKind(): void
    {
        $this->set('role:1', ['cases.misc' => ['held', null, 'nothing'], 'cases.score' => ['held', null, 'nothing']]);
        foreach ([[], ['verdict' => 'masked', 'class' => 'person_name', 'tier' => 'identity'], ['verdict' => 'clear', 'class' => null, 'tier' => null, 'source' => 'admin']] as $decision) {
            if ($decision !== []) {
                $this->decide('misc', $decision);
            }
            foreach (['off', 'on'] as $mode) {
                Settings::set('mode', $mode);
                $this->asRole(1);
                $this->assertSame(['***', null], [$this->got()['misc'], $this->got()['score']], $mode);
            }
        }
    }

    /** For a log of calls: what came covered, and of what nothing came. */
    public function testTheFieldsNothingCameOf(): void
    {
        $this->decide('note', ['verdict' => 'masked', 'class' => 'phone', 'tier' => 'identity', 'source' => 'admin']);
        $this->set('role:1', ['cases.misc' => ['held'], 'cases.score' => ['held', null, 'nothing'], 'cases.note' => ['masked', null, 'redact']]);
        Settings::set('mode', 'on');
        $fields = function (int $role): array {
            $this->app->instance('request', Request::create('/api/v2/crm/_table/cases'));
            $this->asRole($role);
            $this->answer();
            AnsweredFields::publish();

            return $this->app['request']->attributes->get(AnsweredFields::ATTRIBUTE);
        };
        $this->assertEqualsCanonicalizing(['misc', 'score', 'note'], $fields(1)['none']);
        $this->assertContains('born', $fields(1)['masked']);
        $this->assertSame([], array_diff($fields(1)['none'], $fields(1)['masked']), 'they are among the masked ones');
        $this->assertSame([], $fields(2)['none']);
        $this->assertContains('note', $fields(2)['masked']);
    }

    public function testANumberHasNothingToShowInItsPlaceAndAKeyHasAnotherNumber(): void
    {
        $this->decide('score', ['verdict' => 'masked', 'class' => 'financial_personal', 'tier' => 'restricted', 'source' => 'admin']);
        $this->set('role:1', ['cases.score' => ['masked'], 'cases.id' => ['held']]);
        Settings::set('mode', 'on');
        $this->app->instance('request', Request::create('/api/v2/crm/_table/cases'));
        $this->asRole(1);
        $row = $this->answer()->getContent()['resource'][0];
        AnsweredFields::publish();
        $fields = $this->app['request']->attributes->get(AnsweredFields::ATTRIBUTE);
        $this->assertNull($row['score']);
        $this->assertLessThan(0, $row['id']);
        $this->assertContains('score', $fields['none']);
        $this->assertContains('id', $fields['masked']);
        $this->assertNotContains('id', $fields['none']);
    }

    public function testAKeyComesAsAStandIn(): void
    {
        $this->set('role:1', ['cases.id' => ['held']]);
        Settings::set('mode', 'off');
        $this->asRole(1);
        $row = $this->got();
        $this->assertIsInt($row['id']);
        $this->assertLessThan(0, $row['id']);
        $this->assertSame($row['id'], $this->got()['id'], 'always the same');
        $this->expectException(NotFoundException::class);
        $this->tableFlow($this->request('GET'), null, 'cases/5');
    }

    public function testFilterOrderGroupAndFunctions(): void
    {
        $this->set('role:1', self::HELD);
        Settings::set('mode', 'off');
        $this->asRole(1);
        foreach (['misc' => "'blue file'", 'score' => '41', 'note' => "'plain words'"] as $name => $value) {
            $request = $this->request('GET', ['filter' => "$name = $value", 'order' => "$name desc", 'group' => $name, 'fields' => "id,MAX($name)"]);
            $answer = $this->tableFlow($request, new ServiceResponse(['resource' => []]), 'cases');
            $this->assertStringNotContainsString(trim($value, "'"), (string)$request->getParameter('filter'));
            $this->assertNull($request->getParameter('order'));
            $this->assertNull($request->getParameter('group'));
            $this->assertStringNotContainsString('MAX', (string)$request->getParameter('fields'));
            foreach (['filter', 'order', 'group', 'fields'] as $kind) {
                $this->assertStringContainsString("$kind:$name", $answer->getHeaders()[Listener::HEADER_REWRITES]);
            }
        }
        $request = $this->request('GET', ['filter' => "open = 'yes'", 'order' => 'open']);
        $this->tableFlow($request, null, 'cases');
        $this->assertSame(["open = 'yes'", 'open'], [$request->getParameter('filter'), $request->getParameter('order')]);
    }

    public function testInNewRowsRefusedInChangesIgnored(): void
    {
        $this->set('role:1', self::HELD);
        Settings::set('mode', 'off');
        $this->asRole(1);
        $sent = ['id' => 5, 'misc' => '***', 'score' => null, 'seen' => null, 'note' => '***', 'open' => 'no'];
        $request = $this->request('PATCH', [], ['resource' => [$sent]]);
        $this->tableFlow($request, null, 'cases');
        $this->assertSame([['id' => 5, 'open' => 'no']], $request->getPayloadData()['resource']);
        $request = $this->request('PATCH', [], ['resource' => [['id' => 5, 'misc' => 'red file']]]);
        $this->tableFlow($request, null, 'cases');
        $this->assertSame('red file', $request->getPayloadData()['resource'][0]['misc'], 'a value of their own is written');

        $this->expectException(BadRequestException::class);
        $this->expectExceptionMessage(Listener::INSERT_MESSAGE);
        $this->tableFlow($this->request('POST', [], ['resource' => [array_diff_key($sent, ['id' => 1])]]), null, 'cases');
    }

    public function testAWriteCannotFilterOnIt(): void
    {
        $this->set('role:1', self::HELD);
        Settings::set('mode', 'off');
        $this->asRole(1);
        $this->expectException(BadRequestException::class);
        $this->tableFlow($this->request('PATCH', ['filter' => 'score = 41'], ['resource' => [['open' => 'no']]]), null, 'cases');
    }

    public function testOnceItHasAKindItIsMaskedAndHeldAgainWithoutOne(): void
    {
        $this->set('role:1', ['cases.misc' => ['held']]);
        Settings::set('mode', 'preview');
        $this->decide('misc', ['verdict' => 'masked', 'class' => 'person_name', 'tier' => 'identity']);
        $this->asRole(1);
        $value = $this->got()['misc'];
        $this->assertNotContains($value, ['***', 'blue file']);
        $this->asRole(2);
        $this->assertSame('blue file', $this->got()['misc']);

        // A suspicion of the scan settles nothing.
        $this->decide('misc', ['verdict' => 'review', 'class' => 'free_text_pii', 'tier' => 'free_text']);
        $this->asRole(1);
        $this->assertSame('***', $this->got()['misc']);
        $this->decide('misc', ['verdict' => 'clear', 'class' => null, 'tier' => null]);
        $this->asRole(1);
        $this->assertSame('***', $this->got()['misc']);
    }

    public function testNotPersonalEndsIt(): void
    {
        $this->set('role:1', ['cases.misc' => ['held'], 'cases.score' => ['held']]);
        $this->decide('misc', ['source' => 'admin']);
        $ended = CallerColumns::withoutNeed(10);
        $this->changed();
        $this->assertSame([['who' => 'role:1', 'place' => CallerColumns::place(10, 'cases', 'misc')]], $ended);
        $this->asRole(1);
        $this->assertSame(['blue file', null], [$this->got()['misc'], $this->got()['score']]);
    }

    public function testAColumnTheScanDoesNotListAnyMoreStaysHeld(): void
    {
        $this->set('role:1', ['cases.misc' => ['held']]);
        Settings::set('mode', 'off');
        $this->db()->table(Tables::COLUMN)->where('table_name', 'cases')->where('column_name', 'misc')->delete();
        $this->changed();
        $this->asRole(1);
        $this->assertSame('***', $this->got()['misc']);
    }

    public function testAiSessionsOfTheRole(): void
    {
        $this->set('role:1', ['cases.misc' => ['held']]);
        Settings::set('mode', 'off');
        $this->asRole(1);
        $this->asAiSession('/api/v2/crm/_table/cases');
        $this->assertSame('***', $this->got()['misc']);
        // Its own setting does not give it more than the role has.
        $this->set('role:1:ai', ['cases.misc' => ['real']]);
        $this->asRole(1);
        $this->asAiSession('/api/v2/crm/_table/cases');
        $this->assertSame('***', $this->got()['misc']);
        // Held for the AI sessions alone.
        $this->db()->table(Tables::CALLER_COLUMN)->delete();
        $this->set('role:1:ai', ['cases.score' => ['held']]);
        $this->asRole(1);
        $this->asAiSession('/api/v2/crm/_table/cases');
        $this->assertNull($this->got()['score']);
        $this->asRole(1);
        $this->app->instance('request', \Illuminate\Http\Request::create('/api/v2/crm/_table/cases'));
        $this->assertSame(41, $this->got()['score']);
    }

    public function testNewKeysAndWhoIsLeftOutOfThat(): void
    {
        $this->set('new', ['cases.misc' => ['held']]);
        $this->set('role:1', ['cases.misc' => ['general']]);
        Settings::set('mode', 'on');
        foreach ([null, 2] as $role) {
            $this->actAs(null, false, $role, $role === null ? null : 7);
            $this->assertSame('***', $this->got()['misc']);
        }
        $this->asRole(1);
        $this->assertSame('blue file', $this->got()['misc']);
        // Nothing is said about it: with a kind it comes as every column with that kind.
        $this->decide('misc', ['verdict' => 'masked', 'class' => 'national_id', 'tier' => 'restricted']);
        $this->asRole(1);
        $this->assertSame(Masker::redacted(), $this->got()['misc']);
    }

    public function testComputedFieldsRelatedRecordsAndRoutines(): void
    {
        $this->defineTable('files', [
            ['id', 'id', 'clear', null, null], ['case_id', 'integer', 'clear', null, null], ['label', 'string', 'clear', null, null],
            ['label_up', 'string', null, null, null, ['db_function' => [['use' => ['SELECT'], 'function' => 'UPPER(label)', 'function_type' => 'database']]]],
        ], [['name' => 'cases_by_case_id', 'type' => 'belongs_to', 'field' => ['case_id'], 'ref_service_id' => 10, 'ref_table' => 'cases', 'ref_field' => ['id']]]);
        $this->set('role:1', ['cases.misc' => ['held'], 'files.label' => ['held']]);
        Settings::set('mode', 'off');
        $this->asRole(1);
        $row = $this->tableFlow($this->request('GET', ['related' => '*']), new ServiceResponse(['resource' => [
            ['id' => 1, 'case_id' => 5, 'label' => 'green', 'label_up' => 'GREEN', 'cases_by_case_id' => self::one()],
        ]]), 'files')->getContent()['resource'][0];
        $this->assertSame(['***', '***', '***', 'yes'], [$row['label'], $row['label_up'], $row['cases_by_case_id']['misc'], $row['cases_by_case_id']['open']]);

        $rows = $this->tableFlow($this->request('GET'), new ServiceResponse([self::one()]), 'find_cases', '_proc', '{procedure_name}')->getContent();
        $this->assertSame(['***', 'yes'], [$rows[0]['misc'], $rows[0]['open']]);
    }

    public function testNoQueryMoreOnceItWasRead(): void
    {
        $this->set('role:1', self::HELD);
        Settings::set('mode', 'off');
        foreach ([2, 1] as $role) {
            $this->asRole($role);
            $this->got();
            $this->forgetMemos();
            $this->asRole($role);
            $this->db()->flushQueryLog();
            $this->db()->enableQueryLog();
            $this->got();
            $this->assertSame([], array_filter(array_column($this->db()->getQueryLog(), 'query'), static fn (string $q) => str_contains($q, 'dm_')), "role $role");
            $this->db()->disableQueryLog();
        }
    }
}
