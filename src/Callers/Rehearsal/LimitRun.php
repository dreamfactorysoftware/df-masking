<?php

namespace DreamFactory\Core\Masking\Callers\Rehearsal;

use DreamFactory\Core\Exceptions\BadRequestException;
use DreamFactory\Core\Masking\Baselines\RequestLog;
use DreamFactory\Core\Masking\Callers\GivenAgain;
use DreamFactory\Core\Masking\Support\Time;
use Illuminate\Database\Query\Builder;
use Illuminate\Support\Facades\DB;

/**
 * What a rate limit would have done to the calls of the last days: they are counted once more, in the
 * order they came, as the limit counts them. The first call opens a period, which ends after its
 * length; administrators are never limited. A limit of a role has one counter for everybody with it.
 */
final class LimitRun
{
    /** Seconds with calls looked at, the newest ones. */
    private const MOST = 20000;

    private const LENGTHS = ['minute' => 60, 'hour' => 3600, 'day' => 86400, '7-day' => 604800, '30-day' => 2592000];

    public readonly int $rate;
    public readonly int $seconds;
    public readonly string $period;
    public readonly string $type;
    public readonly ?int $roleId;

    /** @var array<string,array{calls:int,over:int,from:int}> "app|id" or "user|id" => its calls, and those above the limit */
    private array $of = [];

    private int $from;

    /** @var array{calls:int,at:?int} most calls within one period */
    private array $busiest = ['calls' => 0, 'at' => null];

    /** @throws BadRequestException */
    public function __construct(private readonly array $limit, private readonly Recorded $log, int $from)
    {
        $this->from = $from;
        $this->type = is_string($limit['type'] ?? null) ? $limit['type'] : 'instance';
        $period = $limit['period'] ?? null;
        $names = array_keys(self::LENGTHS);
        $period = is_numeric($period) ? $names[(int)$period] ?? null : $period;
        $rate = filter_var($limit['rate'] ?? null, FILTER_VALIDATE_INT);
        if (!is_string($period) || !isset(self::LENGTHS[$period]) || $rate === false || $rate < 1) {
            throw new BadRequestException('limit needs a rate (a whole number from 1) and a period: ' . implode(', ', $names) . '.');
        }
        foreach (['instance.role' => 'role_id', 'instance.user' => 'user_id', 'instance.service' => 'service_id', 'instance.user.service' => 'user_id'] as $type => $needs) {
            if ($this->type === $type && !is_numeric($limit[$needs] ?? null)) {
                throw new BadRequestException("A limit of the type $type needs $needs.");
            }
        }
        [$this->rate, $this->period, $this->seconds] = [$rate, $period, self::LENGTHS[$period]];
        $this->roleId = $this->type === 'instance.role' ? (int)$limit['role_id'] : null;
        if ($log->on()) {
            $this->run();
        }
    }

    private function run(): void
    {
        $admins = $this->log->admins();
        $query = $this->log->calls($this->from)
            ->where(static fn (Builder $q) => $q->whereNull('user_id')->orWhereNotIn('user_id', $admins))
            // Refused calls do not get as far as the limit.
            ->whereNotIn('status_code', [401, 403]);
        if ($this->roleId !== null) {
            $query->where('role_id', $this->roleId);
        }
        if (str_starts_with($this->type, 'instance.user')) {
            $query->where('user_id', (int)($this->limit['user_id'] ?? 0));
        } elseif (str_starts_with($this->type, 'instance.each_user')) {
            $query->whereNotNull('user_id');
        }
        if (str_contains($this->type, 'service')) {
            $query->where('service_name', strtolower((string)DB::table('service')->where('id', (int)($this->limit['service_id'] ?? 0))->value('name')));
        }
        $endpoint = trim((string)($this->limit['endpoint'] ?? ''), "/* \t");
        if (str_ends_with($this->type, 'endpoint') && $endpoint !== '') {
            $query->whereRaw("resource LIKE ? ESCAPE '!'", [strtr($endpoint, ['!' => '!!', '%' => '!%', '_' => '!_']) . '%']);
        }
        if (is_string($this->limit['verb'] ?? null) && $this->limit['verb'] !== '') {
            $query->where('verb', strtoupper($this->limit['verb']));
        }
        $rows = $query->groupBy('occurred_at', 'app_id', 'user_id')->orderByDesc('occurred_at')->limit(self::MOST)
            ->get(['occurred_at', 'app_id', 'user_id', DB::raw('COUNT(*) as n')])->reverse()->values();
        if ($rows->count() === self::MOST) {
            $this->from = (int)Time::ts($rows->first()->occurred_at);
        }
        $each = str_starts_with($this->type, 'instance.each_user');
        $counters = [];
        $lately = [];
        $sum = [];
        $times = [];
        // Calls before a key or person was made were of another with the same number.
        $keys = GivenAgain::made(GivenAgain::KEYS, $rows->pluck('app_id'));
        $people = GivenAgain::made(GivenAgain::PEOPLE, $rows->whereNull('app_id')->pluck('user_id'));
        foreach ($rows as $row) {
            $at = $times[$row->occurred_at] ??= (int)Time::ts($row->occurred_at);
            $n = (int)$row->n;
            $counter = $each ? (int)$row->user_id : 0;
            [$opened, $count] = $counters[$counter] ?? [null, 0];
            if ($opened === null || $at >= $opened + $this->seconds) {
                [$opened, $count] = [$at, 0];
            }
            $let = min($n, $this->rate - $count);
            $counters[$counter] = [$opened, $count + $let];
            $who = $row->app_id === null ? 'user|' . $row->user_id : 'app|' . $row->app_id;
            $made = ($row->app_id === null ? $people[(int)$row->user_id] ?? null : $keys[(int)$row->app_id] ?? null) ?? 0;
            if ($at >= $made) {
                $this->of[$who] ??= ['calls' => 0, 'over' => 0, 'from' => max($this->from, $made)];
                $this->of[$who]['calls'] += $n;
                $this->of[$who]['over'] += $n - $let;
            }

            $lately[$counter] ??= new \SplQueue();
            $lately[$counter]->enqueue([$at, $n]);
            $sum[$counter] = ($sum[$counter] ?? 0) + $n;
            while ($lately[$counter]->bottom()[0] <= $at - $this->seconds) {
                $sum[$counter] -= $lately[$counter]->dequeue()[1];
            }
            if ($sum[$counter] > $this->busiest['calls']) {
                $this->busiest = ['calls' => $sum[$counter], 'at' => $at];
            }
        }
    }

    /** Whether the limit is about this caller at all. */
    public function concerns(array $caller): bool
    {
        if ($caller['subject']->admin) {
            return false;
        }

        return $this->roleId !== null ? $caller['role_id'] === $this->roleId : isset($this->of[self::key($caller)]);
    }

    /** @return array{calls:int,over:int,from:?string} its calls the limit counts, from when on, and how many of them it would have refused */
    public function of(array $caller): array
    {
        $of = $this->of[self::key($caller)] ?? ['calls' => 0, 'over' => 0, 'from' => $this->from];

        return ['from' => Time::iso($of['from'])] + $of;
    }

    private static function key(array $caller): string
    {
        // An agent that comes with a key is counted with it.
        if (preg_match('/^mcp:\d+:key:(\d+)$/D', (string)$caller['id'], $m) === 1) {
            return 'app|' . $m[1];
        }

        return $caller['app_id'] !== null ? 'app|' . $caller['app_id'] : 'user|' . $caller['user_id'];
    }

    public function wire(): array
    {
        return [
            'type' => $this->type, 'rate' => $this->rate, 'period' => $this->period, 'seconds' => $this->seconds,
            'calls' => array_sum(array_column($this->of, 'calls')), 'over' => array_sum(array_column($this->of, 'over')),
            'busiest' => ['calls' => $this->busiest['calls'], 'at' => Time::iso($this->busiest['at'])],
            'shared' => $this->roleId !== null || in_array($this->type, ['instance', 'instance.service', 'instance.service.endpoint'], true),
            'from' => Time::iso($this->from), 'known' => $this->log->on(),
        ];
    }
}
