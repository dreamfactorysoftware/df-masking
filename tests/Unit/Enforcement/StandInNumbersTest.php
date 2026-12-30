<?php

declare(strict_types=1);

namespace DreamFactory\Core\Masking\Tests\Unit\Enforcement;

use DreamFactory\Core\Events\PostProcessApiEvent;
use DreamFactory\Core\Exceptions\BadRequestException;
use DreamFactory\Core\Masking\Enforcement\ApiDescription;
use DreamFactory\Core\Masking\Enforcement\Listener;
use DreamFactory\Core\Masking\Enforcement\McpMaskedFields;
use DreamFactory\Core\Masking\Support\PolicyVersion;
use DreamFactory\Core\Masking\Support\Tables;
use DreamFactory\Core\Utility\ServiceResponse;
use Illuminate\Http\Request;
use Illuminate\Http\Response;

/** Numeric keys and dates in answers, requests, the API description and MCP results. */
final class StandInNumbersTest extends EnforcementHarness
{
    protected function setUp(): void
    {
        parent::setUp();
        $type = fn (string $t) => ['db_type' => $t];
        $this->defineTable('members', [
            ['id', 'id', 'clear', null, null], ['member_id', 'integer', 'masked', 'national_id', 'restricted', $type('int')],
            ['born', 'date', 'masked', 'special_category', 'restricted', $type('date')],
        ]);
        $this->defineTable('claims', [
            ['id', 'id', 'clear', null, null], ['member_id', 'integer', 'masked', 'national_id', 'restricted', $type('int')],
            ['amount', 'integer', 'masked', 'national_id', 'restricted', $type('int')],
        ], [
            ['name' => 'notes_by_claim', 'type' => 'has_many', 'field' => ['id'], 'ref_service_id' => 10, 'ref_table' => 'members', 'ref_field' => ['id']],
        ]);
        $columns = fn () => $this->db()->table(Tables::COLUMN);
        $columns()->whereIn('column_name', ['member_id', 'amount'])->update(['db_type' => 'int']);
        $columns()->where('column_name', 'born')->update(['db_type' => 'date', 'mask_format' => 'year_month']);
        PolicyVersion::bump();
    }

    private function answer(string $table, array $row, array $params = []): ServiceResponse
    {
        return $this->tableFlow($this->request('GET', $params), new ServiceResponse(['resource' => [$row]]), $table);
    }

    public function testRecordsJoinAcrossTablesAndRelations(): void
    {
        $member = $this->answer('members', ['id' => 1, 'member_id' => 884213, 'born' => '1984-03-14']);
        $row = $member->getContent()['resource'][0];
        $this->assertIsInt($row['member_id']);
        $this->assertLessThan(-32767, $row['member_id']);
        $this->assertSame('1984-03', $row['born']);
        $this->assertSame('member_id, born', $member->getHeaders()[Listener::HEADER_MASKED_FIELDS]);

        $claim = $this->answer('claims', ['id' => 9, 'member_id' => '884213', 'amount' => 120, 'notes_by_claim' => [['id' => 1, 'member_id' => 884213]]], ['related' => '*'])
            ->getContent()['resource'][0];
        $this->assertSame((string)$row['member_id'], (string)$claim['member_id'], 'the same number, whatever the driver makes of it');
        $this->assertSame($row['member_id'], $claim['notes_by_claim'][0]['member_id']);
        $this->assertNull($claim['amount'], 'no key: as before');
    }

    public function testWhatIsSentBack(): void
    {
        $number = $this->answer('members', ['id' => 1, 'member_id' => 884213])->getContent()['resource'][0]['member_id'];
        $request = $this->request('PATCH', [], ['resource' => [['id' => 1, 'member_id' => $number]]]);
        $this->tableFlow($request, null, 'members');
        $this->assertStringNotContainsString((string)$number, json_encode($request->getPayloadData()), 'an update leaves the field as it is');

        $this->expectException(BadRequestException::class);
        $this->tableFlow($this->request('POST', [], ['resource' => [['member_id' => $number]]]), null, 'members');
    }

    public function testTheApiDescriptionNamesTheKeys(): void
    {
        $describe = function (string $service): array {
            $response = new ServiceResponse(['info' => ['title' => 'x', 'description' => 'The CRM.'], 'paths' => []]);
            ApiDescription::annotate(new PostProcessApiEvent('api_docs', $this->request('GET'), $response, $service));

            return $response->getContent();
        };
        $text = $describe('crm')['info']['description'];
        $this->assertStringStartsWith('The CRM.', $text);
        $this->assertStringContainsString('`member_id`', $text);
        [$keys, $values] = explode('**Masked values.**', $text);
        $this->assertStringNotContainsString('`amount`', $keys);
        $this->assertStringContainsString('| `members` | `born` | year and month (ISO 8601), text | `"2024-03"` |', $values);
        $this->assertMatchesRegularExpression('/\| `claims` \| `member_id` \| number \| `-\d+` \|/', $values);
        $this->assertSame('The CRM.', $describe('mongo')['info']['description']);
    }

    private function mcp(string $body, string $answer, string $type, \Closure $reads): Response
    {
        $request = Request::create('/mcp/data', 'POST', [], [], [], [], $body);

        return (new McpMaskedFields())->handle($request, function () use ($reads, $answer, $type) {
            // The daemon's REST calls: requests of their own with the trace id of the MCP request.
            $this->app->instance('request', Request::create('/api/v2/crm/_table/members', 'GET', [], [], [], [
                'HTTP_X_DREAMFACTORY_TRACE_ID' => \DreamFactory\Core\Utility\TraceId::get(),
            ]));
            $reads();

            return new Response($answer, 200, ['Content-Type' => $type]);
        });
    }

    public function testMcpResultsNameTheirMaskedFields(): void
    {
        $call = '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get","arguments":{}}}';
        $result = '{"jsonrpc":"2.0","id":1,"result":{"content":[],"structuredContent":{}}}';
        $reads = function (): void {
            $this->answer('members', ['id' => 1, 'member_id' => 884213]);
            $this->answer('customers', $this->record());
        };
        $expected = [
            ['service' => 'crm', 'table' => 'members', 'fields' => ['member_id']],
            ['service' => 'crm', 'table' => 'customers', 'fields' => ['name', 'email', 'ssn']],
        ];
        $response = $this->mcp($call, $result, 'application/json', $reads);
        $this->assertSame($expected, json_decode($response->getContent(), true)['result']['_meta'][McpMaskedFields::META]);
        $this->assertStringContainsString('"structuredContent":{}', $response->getContent());
        $this->assertSame('crm.members.member_id, crm.customers.name, crm.customers.email, crm.customers.ssn', $response->headers->get(Listener::HEADER_MASKED_FIELDS));

        $sse = $this->mcp($call, "event: message\ndata: $result\n\n", 'text/event-stream', $reads)->getContent();
        $this->assertStringStartsWith("event: message\ndata: {", $sse);
        $this->assertStringContainsString(McpMaskedFields::META, $sse);
        $this->assertStringEndsWith("}\n\n", $sse);

        $this->assertSame($result, $this->mcp($call, $result, 'application/json', fn () => null)->getContent(), 'nothing masked');
        $this->assertSame($result, $this->mcp('{"method":"tools/list"}', $result, 'application/json', $reads)->getContent(), 'no tool call');
    }
}
