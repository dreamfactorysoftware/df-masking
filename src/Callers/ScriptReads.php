<?php

namespace DreamFactory\Core\Masking\Callers;

use DreamFactory\Core\Masking\Support\Catalog;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Schema;

/**
 * Scripts, scheduled tasks and built API endpoints that read tables with sensitive columns inside the
 * server, as far as that can be told from what is stored: a script names what it reads in its code
 * ("claims/_table/members"), a task and an endpoint in their settings.
 *
 * What cannot be told is said: code that puts the name of a service or a table together while it runs,
 * or that is kept in a file service, may read anything. Nothing is run to find out. Holds names, never code.
 */
final class ScriptReads
{
    public const EVENT_SCRIPT = 'event_script';
    public const SCRIPT_SERVICE = 'script_service';
    public const SCHEDULED_TASK = 'scheduled_task';
    public const ENDPOINT = 'api_endpoint';

    /** Which tables it reads is worked out while it runs. */
    public const DYNAMIC = 'dynamic';
    /** It asks for related records, which come from other tables than the ones it names. */
    public const RELATED = 'related';
    /** It runs a stored procedure or function, which may read any table. */
    public const ROUTINE = 'routine';
    /** The code is in a file service. */
    public const STORED_ELSEWHERE = 'stored_elsewhere';
    /** The settings could not be read. */
    public const UNREADABLE = 'unreadable';

    /** It reads as whoever called the API it belongs to. */
    public const AS_CALLER = 'caller';
    public const AS_KEY = 'key';
    public const AS_PERSON = 'person';
    /** Neither a key nor a person: gets what new keys get. */
    public const AS_NOBODY = 'nobody';

    /** Most entries listed. */
    private const MOST = 200;
    /** Longest code looked through. */
    private const LONGEST = 1_000_000;

    private const GET = 1;

    /** @var array<string,array<string,array>> service and table, lower case => a table of Reach */
    private array $tables = [];

    /** @var list<array> */
    private array $found = [];

    private bool $known = true;

    /** @var array<string,string> name of a script service, lower case => its code */
    private array $codes = [];

    private function __construct(Reach ...$reach)
    {
        foreach ($reach as $one) {
            foreach ($one->tables() as $table) {
                $this->tables[mb_strtolower($table['service'])][mb_strtolower($table['table'])] ??= $table;
            }
        }
    }

    /**
     * `known`: whether `list` is everything there is. `list` has active ones that read a sensitive column,
     * or of which that is not known (`known` false, `why`); `tables` is what is known of them all the same.
     *
     * @return array{known:bool,more:int,list:list<array{kind:string,id:int|string,name:string,known:bool,why:?string,runs_as:string,runs_as_name:?string,
     *               tables:list<array{service:string,table:string,columns:int,classes:list<string>}>}>}
     */
    public static function find(Reach $reach): array
    {
        $self = self::look($reach);
        $known = $self->known && $self->notTold() === [];

        return ['known' => $known, 'more' => max(0, count($self->found) - self::MOST), 'list' => array_slice($self->found, 0, self::MOST)];
    }

    /** The same for questions about single tables: those with a sensitive column under one of these. */
    public static function look(Reach ...$reach): self
    {
        $self = new self(...$reach);
        foreach (['events', 'services', 'tasks', 'endpoints'] as $kind) {
            try {
                $self->$kind();
            } catch (\Throwable $e) {
                Log::warning("df-masking: what $kind read could not be told: " . $e->getMessage());
                $self->known = false;
            }
        }

        return $self;
    }

    /** Whether the settings of all of them could be read. */
    public function isKnown(): bool
    {
        return $this->known;
    }

    /** @return list<array> entries as in find() of which it cannot be told what else they read */
    public function notTold(): array
    {
        return array_values(array_filter($this->found, static fn (array $one): bool => !$one['known']));
    }

    /** @return list<array> entries as in find() that name this table */
    public function readersOf(string $service, string $table): array
    {
        return array_values(array_filter($this->found, static fn (array $one): bool => self::names($one, $service, $table)));
    }

    private static function names(array $one, string $service, string $table): bool
    {
        foreach ($one['tables'] as $of) {
            if (strcasecmp($of['service'], $service) === 0 && strcasecmp($of['table'], $table) === 0) {
                return true;
            }
        }

        return false;
    }

    /** Whether a call of a script service, or of a built endpoint, may read this table: it names it, or cannot be told. */
    public function mayRead(string $called, string $service, string $table): bool
    {
        $called = mb_strtolower($called);
        if (!$this->known) {
            return true;
        }
        $names = $this->calledBy(isset($this->codes[$called]) ? $called : self::ENDPOINT);
        foreach ($this->found as $one) {
            $name = match ($one['kind']) {
                self::SCRIPT_SERVICE => mb_strtolower($one['name']),
                self::ENDPOINT => self::ENDPOINT,
                default => null,
            };
            if ($name !== null && isset($names[$name]) && (!$one['known'] || self::names($one, $service, $table))) {
                return true;
            }
        }

        return false;
    }

    /** @return array<string,true> a script service and those its code names, and so on; ENDPOINT for one that is no script service */
    private function calledBy(string $service): array
    {
        $all = [];
        $open = [$service];
        while (($name = array_pop($open)) !== null) {
            if (isset($all[$name])) {
                continue;
            }
            $all[$name] = true;
            foreach (isset($this->codes[$name]) ? $this->others() : [] as $other => $isScript) {
                if (preg_match('~["\x27`]/?' . preg_quote((string)$other, '~') . '(?=["\x27`/?])~i', $this->codes[$name]) === 1) {
                    $open[] = $isScript ? (string)$other : self::ENDPOINT;
                }
            }
        }

        return $all;
    }

    /** @var array<string,bool>|null services with code or built endpoints, by name in lower case => whether it is a script */
    private ?array $others = null;

    /** @return array<string,bool> */
    private function others(): array
    {
        return $this->others ??= array_fill_keys(array_map('strval', array_keys($this->codes)), true)
            + array_fill_keys(array_map(mb_strtolower(...), DB::table('service')->where('type', 'api_builder')->pluck('name')->all()), false);
    }

    private function events(): void
    {
        if (Schema::hasTable('event_script')) {
            foreach (DB::table('event_script')->where('is_active', true)->orderBy('name')->get(['name', 'content', 'storage_service_id', 'storage_path']) as $row) {
                $this->add(self::EVENT_SCRIPT, (string)$row->name, (string)$row->name, ...self::code($row));
            }
        }
    }

    private function services(): void
    {
        if (Schema::hasTable('script_config')) {
            $rows = DB::table('script_config as c')->join('service as s', 's.id', '=', 'c.service_id')->where('s.is_active', true)->orderBy('s.name')
                ->get(['s.id', 's.name', 'c.content', 'c.storage_service_id', 'c.storage_path']);
            foreach ($rows as $row) {
                $this->codes[mb_strtolower((string)$row->name)] = substr((string)$row->content, 0, self::LONGEST);
                $this->add(self::SCRIPT_SERVICE, (int)$row->id, (string)$row->name, ...self::code($row));
            }
        }
    }

    private function tasks(): void
    {
        if (!Schema::hasTable('scheduler_tasks')) {
            return;
        }
        $rows = DB::table('scheduler_tasks as t')->join('service as s', 's.id', '=', 't.service_id')->where('t.is_active', true)->orderBy('t.name')
            ->get(['t.id', 't.name', 't.component', 't.verb_mask', 't.app_id', 't.user_id', 's.name as service']);
        foreach ($rows as $row) {
            $reads = ((int)$row->verb_mask & self::GET) !== 0;
            // One that runs a script is listed with it, by the script's own name.
            $places = $reads ? self::places($row->service . '/' . ltrim((string)$row->component, '/')) : [];
            [$as, $name] = match (true) {
                $row->app_id !== null => [self::AS_KEY, DB::table('app')->where('id', $row->app_id)->value('name')],
                $row->user_id !== null => [self::AS_PERSON, DB::table('user')->where('id', $row->user_id)->value('name')],
                default => [self::AS_NOBODY, null],
            };
            $this->add(self::SCHEDULED_TASK, (int)$row->id, (string)$row->name, $places, self::more((string)$row->component), $as, $name);
        }
    }

    private function endpoints(): void
    {
        if (!Schema::hasTable('api_builder_endpoint')) {
            return;
        }
        foreach (DB::table('api_builder_endpoint')->where('is_active', true)->orderBy('path')->get(['id', 'method', 'path', 'label', 'execution_plan']) as $row) {
            $plan = json_decode((string)$row->execution_plan, true);
            $places = [];
            $why = is_array($plan) ? null : self::UNREADABLE;
            foreach (is_array($plan) && is_array($plan['steps'] ?? null) ? $plan['steps'] : [] as $step) {
                if (!is_array($step) || ($step['type'] ?? 'service_request') !== 'service_request' || strtoupper((string)($step['method'] ?? 'GET')) !== 'GET' || !is_string($step['service'] ?? null)) {
                    continue;
                }
                $resource = is_string($step['resource'] ?? null) ? ltrim($step['resource'], '/') : '';
                if (preg_match('~^_table/\{~', $resource) === 1) {
                    $why = self::DYNAMIC; // the caller says which table
                }
                $why ??= self::more($resource . (($step['params']['related'] ?? '') !== '' ? '?related' : ''));
                array_push($places, ...self::places($step['service'] . '/' . $resource));
            }
            $name = (string)($row->label ?? '') !== '' ? (string)$row->label : strtoupper((string)$row->method) . ' ' . $row->path;
            $this->add(self::ENDPOINT, (int)$row->id, $name, $places, $why);
        }
    }

    /** @return array{0:list<array{0:string,1:string}>,1:?string} what the code of a script names, and why that may not be all */
    private static function code(object $row): array
    {
        $code = trim((string)$row->content);
        if ((int)$row->storage_service_id !== 0 && (string)$row->storage_path !== '') {
            return [self::places($code), self::STORED_ELSEWHERE];
        }

        return [self::places($code), strlen($code) > self::LONGEST || self::isDynamic($code) ? self::DYNAMIC : self::more($code)];
    }

    /** What else it may read than what it names. */
    private static function more(string $code): ?string
    {
        return match (true) {
            preg_match('~(?<![\w])_(?:proc|func)/~', $code) === 1 => self::ROUTINE,
            str_contains($code, '_table/') && preg_match('~\brelated\b~', $code) === 1 => self::RELATED,
            default => null,
        };
    }

    /**
     * Services and tables named as a whole. Addresses of the HTTP API do not count: such a call has a key
     * of its own, and is a call like any other.
     *
     * @return list<array{0:string,1:string}>
     */
    private static function places(string $code): array
    {
        preg_match_all('~(?<![\w/.-])/?([A-Za-z0-9][\w-]*)/_table/([^\s"\x27`/?#&{}$+()<>,;%\x5C]+)(?=["\x27`/?#&\s]|$)~', substr($code, 0, self::LONGEST), $m, PREG_SET_ORDER);

        return array_map(static fn (array $one): array => [$one[1], rawurldecode($one[2])], $m);
    }

    /** Whether the code calls an API whose name, or whose table, it puts together. */
    private static function isDynamic(string $code): bool
    {
        // "claims/_table/" + name, "claims/_table/{$name}", "claims/_table/%s", and the same for the service
        if (preg_match('~_table/?["\x27`]\s*[.+,%]|_table/[^\s"\x27`/?#&]*[{$%]|(?:[+.]\s*["\x27`]|[}])/?_table/~', $code) === 1) {
            return true;
        }

        // $get = $platform["api"]->get; $get($path)
        if (preg_match('~([$\w]+)\s*=\s*[^\n;=]*\bapi\b["\x27\]]*\s*(?:\.|->|\[\s*["\x27])\s*get\b["\x27\]]*\s*(?:;|\n|$)~', $code, $m) === 1
            && preg_match('~' . preg_quote($m[1], '~') . '\s*\(\s*(?:[^\s"\x27`)]|["`]\$)~', $code) === 1) {
            return true;
        }

        // platform.api.get(path), $api->get($path), api.get(`${service}/...`), api.get('claims' + path)
        return preg_match('~\b(?:api|platform)\b["\x27\]]*\s*(?:\.|->|\[\s*["\x27])\s*(?:get|call)\b["\x27\]]*\s*\(\s*(?:[^\s"\x27`)]|["`]\$|["\x27`][\w-]*/?["\x27`]\s*[.+])~i', $code) === 1;
    }

    /** @param list<array{0:string,1:string}> $places */
    private function add(string $kind, int|string $id, string $name, array $places, ?string $why = null, string $as = self::AS_CALLER, ?string $asName = null): void
    {
        $tables = [];
        foreach ($places as [$service, $table]) {
            $one = $this->tables[mb_strtolower($service)][mb_strtolower($table)] ?? null;
            if ($one !== null) {
                $classes = array_values(array_unique(array_filter(array_map(static fn (object $c): ?string => Catalog::has($c->class) ? (string)$c->class : null, $one['columns']))));
                $tables[$one['service'] . '|' . $one['table']] = ['service' => $one['service'], 'table' => $one['table'], 'columns' => count($one['columns']), 'classes' => $classes];
            }
        }
        if ($tables !== [] || $why !== null) {
            $this->found[] = [
                'kind' => $kind, 'id' => $id, 'name' => $name, 'known' => $why === null, 'why' => $why,
                'runs_as' => $as, 'runs_as_name' => $asName, 'tables' => array_values($tables),
            ];
        }
    }
}
