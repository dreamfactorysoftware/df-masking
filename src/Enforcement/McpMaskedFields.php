<?php

declare(strict_types=1);

namespace DreamFactory\Core\Masking\Enforcement;

use DreamFactory\Core\Masking\Support\Caller;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Log;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpFoundation\StreamedResponse;

/**
 * Names the masked fields in the answer of an MCP tool, as the response header does for a REST call:
 *
 *   "result": {"content": [...], "_meta": {"dreamfactory/masked_fields":
 *       [{"service": "claims", "table": "members", "fields": ["ssn", "member_id"]}]}}
 *
 * The MCP daemon reads data with REST calls that carry the trace id of the MCP request. This
 * middleware opens a note in the cache under that id for a tool call, the listener adds what it
 * masked in each of those calls, and the answer takes the note along. No `_meta` means nothing was
 * masked, or that it is not known: the note is a help and never holds an answer up.
 */
final class McpMaskedFields
{
    public const META = 'dreamfactory/masked_fields';

    private const KEY = 'df-masking:mcp:';
    private const SECONDS = 600;
    private const TRACE = 'DreamFactory\\Core\\Utility\\TraceId';

    public function handle(Request $request, \Closure $next): mixed
    {
        if (!$request->isMethod('POST') || preg_match('#^mcp/[A-Za-z0-9_-]+$#D', $request->path()) !== 1
            || !str_contains((string)$request->getContent(), 'tools/call') || !method_exists(self::TRACE, 'get')) {
            return $next($request);
        }
        $key = null;
        try {
            $key = self::KEY . self::TRACE::get();
            Cache::put($key, [], self::SECONDS);
        } catch (\Throwable $e) {
            Log::debug('df-masking: no note of masked fields for an MCP call: ' . $e->getMessage());
        }
        $response = $next($request);
        try {
            $noted = $key === null ? null : Cache::pull($key);
            if (is_array($noted) && $noted !== [] && $response instanceof Response && !$response instanceof StreamedResponse) {
                self::add($response, $noted);
            }
        } catch (\Throwable $e) {
            Log::debug('df-masking: masked fields could not be added to an MCP answer: ' . $e->getMessage());
        }

        return $response;
    }

    /**
     * Called for every answer with masked fields; only notes them for an MCP tool call.
     *
     * @param list<string> $fields
     */
    public static function note(Caller $caller, string $service, string $table, array $fields): void
    {
        if (!$caller->aiFromTraceHeader()) {
            return;
        }
        try {
            $trace = app()->bound('request') ? (string)app('request')->headers->get(Caller::HEADER_TRACE_ID) : '';
            $key = self::KEY . $trace;
            if ($trace === '' || !is_array(Cache::get($key))) {
                return;
            }
            $add = static function () use ($key, $service, $table, $fields): void {
                $noted = Cache::get($key);
                if (is_array($noted)) {
                    $noted[$service . "\0" . $table] = array_values(array_unique([...($noted[$service . "\0" . $table] ?? []), ...$fields]));
                    Cache::put($key, $noted, self::SECONDS);
                }
            };
            // A tool may read several tables at once.
            Cache::getStore() instanceof \Illuminate\Contracts\Cache\LockProvider ? Cache::lock($key . ':lock', 5)->block(1, $add) : $add();
        } catch (\Throwable $e) {
            Log::debug('df-masking: masked fields could not be noted for an MCP call: ' . $e->getMessage());
        }
    }

    /** @param array<string,list<string>> $noted */
    private static function add(Response $response, array $noted): void
    {
        $body = $response->getContent();
        if (!is_string($body)) {
            return;
        }
        $meta = [];
        $names = [];
        foreach ($noted as $place => $fields) {
            [$service, $table] = explode("\0", (string)$place, 2);
            $meta[] = ['service' => $service, 'table' => $table, 'fields' => $fields];
            foreach ($fields as $field) {
                $names[] = "$service.$table.$field";
            }
        }
        if (str_contains((string)$response->headers->get('Content-Type'), 'text/event-stream')) {
            $new = preg_replace_callback('/^data: (.+)$/m', static fn (array $m) => 'data: ' . (self::withMeta($m[1], $meta) ?? $m[1]), $body);
        } else {
            $new = self::withMeta($body, $meta);
        }
        if (is_string($new) && $new !== $body) {
            $response->setContent($new);
            if ($response->headers->has('Content-Length')) {
                $response->headers->set('Content-Length', (string)strlen($new));
            }
            $response->headers->set(Listener::HEADER_MASKED_FIELDS, Headers::names($names));
        }
    }

    /** One JSON-RPC message, or null when it is no result (objects stay objects, empty ones too). */
    private static function withMeta(string $json, array $meta): ?string
    {
        $message = json_decode($json);
        if (!is_object($message) || !is_object($message->result ?? null)) {
            return null;
        }
        $message->result->_meta = is_object($message->result->_meta ?? null) ? $message->result->_meta : new \stdClass();
        $message->result->_meta->{self::META} = $meta;
        $new = json_encode($message, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_PRESERVE_ZERO_FRACTION);

        return $new === false ? null : $new;
    }
}
