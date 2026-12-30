<?php

namespace DreamFactory\Core\Masking\Callers;

use DreamFactory\Core\Masking\Baselines\RequestLog;
use DreamFactory\Core\Masking\Baselines\State;
use DreamFactory\Core\Masking\Support\Subject;
use DreamFactory\Core\Masking\Support\Time;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Schema;

/**
 * Everybody who calls the API, one entry for each way of coming in: every key with a role, every
 * agent, the AI clients of each MCP server by the way they sign in, everybody who signs in with a
 * role, the administrators, and AI signed in as an administrator.
 *
 * Masking is set for a role, or for the AI sessions of a role, or for administrators: callers with
 * the same `switch` always get the same. Holds names and ids, never a key.
 *
 * Not listed: keys without a role (the built-in apps for one). They let nobody read anything; who
 * signs in with them is listed as a person or an administrator.
 */
final class CallerList
{
    public const KEY = 'key';
    public const AGENT = 'agent';
    public const AI_ADMIN = 'agent_as_admin';
    public const ADMINS = 'admins';
    public const PERSON = 'person';
    public const KINDS = [self::KEY, self::AGENT, self::AI_ADMIN, self::ADMINS, self::PERSON];

    public const VIA_AGENT = 'agent';
    public const VIA_CHAT = 'chat';
    public const VIA_MCP_KEY = 'mcp_key';
    public const VIA_MCP_PERSON = 'mcp_person';

    public const SWITCH_ADMINS = 'admins';
    public const SWITCH_AI_ADMINS = 'admins:ai';

    /** Days of the request log looked at for the last read. */
    private const DAYS = 30;

    private function __construct()
    {
    }

    /**
     * @return list<array{kind:string,id:string,name:string,role_id:?int,subject:Subject,switch:string,people:list<string>,
     *                    active:bool,via:?string,key:?string,services:?list<string>,app_id:?int,user_id:?int,created_by?:?string,writes?:bool}>
     *         `writes`: false for an MCP server without tools that write; `created_by`: who made the key; `key`: the name of the key an agent uses; `services`: the databases an MCP server offers, null for all
     */
    public static function all(Reach $reach): array
    {
        $assigned = self::assigned();
        $keys = [];
        $agents = [];
        $agentRows = self::agents();
        $apps = DB::table('app')->whereNotNull('role_id')->orderBy('name')->orderBy('id')->get(['id', 'name', 'role_id', 'is_active', 'created_by_id']);
        $makers = self::makers($apps->pluck('created_by_id')->filter()->all());
        foreach ($apps as $app) {
            $name = (string)$app->name;
            $roleId = (int)$app->role_id;
            $agent = preg_match('/^agent:(\d+)$/D', $name, $m) === 1 ? (int)$m[1] : null;
            $chat = $agent === null && preg_match('/^ai-agent-app-role-\d+$/D', $name) === 1;
            $entry = [
                'kind' => self::KEY, 'id' => (string)$app->id, 'name' => $name, 'role_id' => $roleId, 'subject' => Subject::role($roleId),
                'switch' => self::roleSwitch($roleId), 'people' => self::names($assigned, static fn (object $a) => (int)$a->app_id === (int)$app->id),
                'active' => (bool)$app->is_active && $reach->roleActive($roleId), 'via' => null, 'key' => null, 'services' => null,
                'app_id' => (int)$app->id, 'user_id' => null, 'created_by' => $makers[(int)$app->created_by_id] ?? null,
            ];
            if ($agent === null && !$chat) {
                $keys[] = $entry;
                continue;
            }
            $row = $agentRows[$agent] ?? null;
            $agents[] = [
                'kind' => self::AGENT, 'id' => $chat ? 'chat:' . $app->id : 'agent:' . $agent,
                'name' => $row !== null ? (string)$row->name : $name,
                'subject' => Subject::role($roleId, true), 'switch' => self::roleSwitch($roleId, true),
                'people' => $row !== null && $row->owner !== null ? [$row->owner] : $entry['people'],
                'active' => $entry['active'] && ($row === null || $row->active),
                'via' => $chat ? self::VIA_CHAT : self::VIA_AGENT, 'key' => $name,
            ] + $entry;
        }

        $people = [];
        foreach ($assigned as $row) {
            $id = $row->user_id . ':' . $row->role_id;
            if (!isset($people[$id]) && $row->app_active) {
                $people[$id] = self::entry(self::PERSON, $id, $row->person, (int)$row->role_id, false, [$row->person], $reach, ['user_id' => (int)$row->user_id]);
            }
        }

        $admins = self::adminNames();
        $common = ['role_id' => null, 'people' => $admins, 'active' => $admins !== [], 'via' => null, 'key' => null, 'services' => null, 'app_id' => null, 'user_id' => null];

        return array_merge(
            $keys,
            $agents,
            self::mcp($reach, $keys, $assigned),
            [
                ['kind' => self::AI_ADMIN, 'id' => 'admins', 'name' => 'AI signed in as an administrator', 'subject' => Subject::admin(null, true), 'switch' => self::SWITCH_AI_ADMINS] + $common,
                ['kind' => self::ADMINS, 'id' => 'admins', 'name' => 'Administrators', 'subject' => Subject::admin(null), 'switch' => self::SWITCH_ADMINS] + $common,
            ],
            array_values($people)
        );
    }

    public static function roleSwitch(int $roleId, bool $ai = false): string
    {
        return 'role:' . $roleId . ($ai ? ':ai' : '');
    }

    /**
     * When each caller last read a table, by the request log; tests from the admin interface do not
     * count, or with $tests nothing else does. The log does not tell apart how an AI client signed in to an MCP server.
     *
     * @return \Closure(array):?string for an entry of all()
     */
    public static function lastReads(?string $service = null, ?string $table = null, bool $tests = false): \Closure
    {
        $byApp = [];
        $byUser = [];
        try {
            if (Schema::hasTable(RequestLog::TABLE) && (!$tests || Schema::hasColumn(RequestLog::TABLE, 'console'))) {
                $rows = DB::table(RequestLog::TABLE)
                    ->where('occurred_at', '>=', Time::fromTs(time() - self::DAYS * 86400))
                    ->where('verb', 'GET')->where('status_code', '<', 400)->where('resource', 'like', '_table/%')
                    ->when(Schema::hasColumn(RequestLog::TABLE, 'console'), static fn ($q) => $q->where('console', $tests))
                    ->when($service !== null, static fn ($q) => $q->where('service_name', $service))
                    ->when($table !== null, static fn ($q) => $q->where('table_name', $table))
                    ->groupBy('app_id', 'user_id')
                    ->get(['app_id', 'user_id', DB::raw('MAX(occurred_at) as last_at')]);
                // Older calls with the same number are of somebody who was deleted.
                [$keys, $humans] = [GivenAgain::made(GivenAgain::KEYS, $rows->pluck('app_id')), GivenAgain::made(GivenAgain::PEOPLE, $rows->pluck('user_id'))];
                foreach ($rows as $row) {
                    $at = Time::ts($row->last_at);
                    if ($at >= ($keys[(int)$row->app_id] ?? 0)) {
                        $byApp[(int)$row->app_id] = max($byApp[(int)$row->app_id] ?? 0, $at);
                    }
                    if ($at >= ($humans[(int)$row->user_id] ?? 0)) {
                        $byUser[(int)$row->user_id] = max($byUser[(int)$row->user_id] ?? 0, $at);
                    }
                }
            }
        } catch (\Throwable $e) {
            Log::warning('df-masking: the last reads could not be read from the request log: ' . $e->getMessage());
        }
        $admins = $byUser === [] ? [] : DB::table('user')->where('is_sys_admin', true)->pluck('id')->all();
        $byAdmin = max([0, ...array_values(array_intersect_key($byUser, array_flip($admins)))]);

        return static fn (array $caller): ?string => Time::iso((match ($caller['kind']) {
            self::KEY => $byApp[$caller['app_id']] ?? 0,
            self::AGENT => $caller['app_id'] === null ? 0 : $byApp[$caller['app_id']] ?? 0,
            self::PERSON => $byUser[$caller['user_id']] ?? 0,
            self::ADMINS => $byAdmin,
            default => 0,
        }) ?: null);
    }

    /** @return list<object> active MCP servers with their settings */
    private static function servers(): array
    {
        return !Schema::hasTable('mcp_server_config') ? [] : DB::table('service as s')->join('mcp_server_config as c', 'c.service_id', '=', 's.id')
            ->where('s.is_active', true)->where('s.type', 'mcp')->orderBy('s.name')
            ->get(['c.*', 's.id', 's.name', 's.label'])->all();
    }

    /** @return list<string>|null the databases a server offers, null for all */
    private static function offered(object $server): ?array
    {
        $offered = is_string($server->exposed_services) ? json_decode($server->exposed_services, true) : null;
        $offered = array_values(array_filter(is_array($offered) ? $offered : [], 'is_string'));

        // Without a list a server offers nothing, unless it is told to offer everything (see AvailableServices of df-mcp-server).
        return $offered === [] && !filter_var($server->scope_tools ?? config('mcp.scope_tools', true), FILTER_VALIDATE_BOOLEAN) ? null : $offered;
    }

    /** Whether a server has tools that write. */
    private static function writes(object $server): bool
    {
        return (bool)($server->allow_writes ?? true);
    }

    /** @return list<string>|null the databases that at least one MCP server has tools to write to, null for all */
    public static function writableByMcp(): ?array
    {
        $out = [];
        foreach (self::servers() as $server) {
            if (self::writes($server)) {
                $offered = self::offered($server);
                if ($offered === null) {
                    return null;
                }
                $out = [...$out, ...$offered];
            }
        }

        return array_values(array_unique($out));
    }

    /** The AI clients of the MCP servers: one entry per key they may send, one per role people sign in with. */
    private static function mcp(Reach $reach, array $keys, array $assigned): array
    {
        $out = [];
        foreach (self::servers() as $server) {
            $serviceId = (int)$server->id;
            $label = is_string($server->label) && trim($server->label) !== '' ? trim($server->label) : (string)$server->name;
            $offered = self::offered($server);
            $writes = self::writes($server);
            $may = static fn (int $roleId): bool => !$server->require_role_access || $reach->usesService($roleId, $serviceId);
            foreach ($server->allow_api_key_auth ? $keys : [] as $key) {
                if ($key['active'] && $may($key['role_id'])) {
                    $out[] = self::entry(self::AGENT, "mcp:$serviceId:key:" . $key['id'], "$label, key " . $key['name'], $key['role_id'], true, $key['people'], $reach,
                        ['via' => self::VIA_MCP_KEY, 'key' => $key['name'], 'services' => $offered, 'writes' => $writes]);
                }
            }
            $roles = [];
            foreach ($assigned as $row) {
                if ($server->app_id === null || (int)$row->app_id === (int)$server->app_id) {
                    $roles[(int)$row->role_id][] = $row->person;
                }
            }
            $default = $server->app_id === null ? null : DB::table('app')->where('id', $server->app_id)->value('role_id');
            if ($default !== null) {
                $roles[(int)$default] ??= [];
            }
            foreach ($roles as $roleId => $names) {
                if ($may($roleId)) {
                    $out[] = self::entry(self::AGENT, "mcp:$serviceId:role:$roleId", "$label, signed in as " . ($reach->roleName($roleId) ?? "role $roleId"), $roleId, true,
                        array_values(array_unique($names)), $reach, ['via' => self::VIA_MCP_PERSON, 'services' => $offered, 'writes' => $writes]);
                }
            }
        }

        return $out;
    }

    private static function entry(string $kind, string $id, string $name, int $roleId, bool $ai, array $people, Reach $reach, array $more): array
    {
        return $more + [
            'kind' => $kind, 'id' => $id, 'name' => $name, 'role_id' => $roleId, 'subject' => Subject::role($roleId, $ai),
            'switch' => self::roleSwitch($roleId, $ai), 'people' => $people, 'active' => $reach->roleActive($roleId), 'via' => null, 'key' => null,
            'services' => null, 'app_id' => null, 'user_id' => null,
        ];
    }

    /** @return array<int,string> user id => name; somebody who left is still who made the key */
    private static function makers(array $ids): array
    {
        $names = [];
        foreach (array_chunk(array_values(array_unique($ids)), 500) as $chunk) {
            foreach (DB::table('user')->whereIn('id', $chunk)->get(['id', 'name', 'first_name', 'last_name', 'email']) as $row) {
                $names[(int)$row->id] = State::personName($row);
            }
        }

        return $names;
    }

    /** @return list<object> active people with a role: user_id, app_id, role_id, person, app_active */
    private static function assigned(): array
    {
        $rows = DB::table('user_to_app_to_role as uar')
            ->join('user as u', 'u.id', '=', 'uar.user_id')
            ->leftJoin('app as a', 'a.id', '=', 'uar.app_id')
            ->where('u.is_active', true)->whereNotNull('uar.role_id')
            ->orderBy('u.name')->orderBy('uar.role_id')->orderBy('uar.id')
            ->get(['uar.user_id', 'uar.app_id', 'uar.role_id', 'a.is_active as app_active', 'u.id', 'u.name', 'u.first_name', 'u.last_name', 'u.email']);
        $out = [];
        foreach ($rows as $row) {
            // The user AI Chat works with comes in with its key.
            if (preg_match('/^ai-agent-role-\d+@dreamfactory\.local$/i', (string)$row->email) !== 1) {
                $row->person = State::personName($row);
                $out[] = $row;
            }
        }

        return $out;
    }

    /** @return list<string> */
    private static function names(array $assigned, \Closure $which): array
    {
        return array_values(array_unique(array_map(static fn (object $a) => $a->person, array_filter($assigned, $which))));
    }

    /** @return list<string> administrators without a role of their own */
    private static function adminNames(): array
    {
        $rows = DB::table('user')->where('is_sys_admin', true)->where('is_active', true)
            ->whereNotExists(static function ($q): void {
                $q->select(DB::raw(1))->from('user_to_app_to_role')->whereColumn('user_to_app_to_role.user_id', 'user.id');
            })
            ->orderBy('name')->orderBy('id')->get(['id', 'name', 'first_name', 'last_name', 'email']);

        return array_map(static fn (object $row) => State::personName($row), $rows->all());
    }

    /** @return array<int,object> id => name, active, owner */
    private static function agents(): array
    {
        if (!Schema::hasTable('agents')) {
            return [];
        }
        $more = array_values(array_intersect(['owner_id', 'is_active'], Schema::getColumnListing('agents')));
        $agents = DB::table('agents')->get(['id', 'name', ...$more]);
        $owners = [];
        foreach (DB::table('user')->whereIn('id', $agents->pluck('owner_id')->filter()->unique()->all())->get(['id', 'name', 'first_name', 'last_name', 'email']) as $user) {
            $owners[(int)$user->id] = State::personName($user);
        }
        $out = [];
        foreach ($agents as $agent) {
            $out[(int)$agent->id] = (object)[
                'name' => $agent->name, 'active' => (bool)($agent->is_active ?? true), 'owner' => $owners[(int)($agent->owner_id ?? 0)] ?? null,
            ];
        }

        return $out;
    }
}
