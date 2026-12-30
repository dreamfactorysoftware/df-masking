<?php

namespace DreamFactory\Core\Masking\Callers;

use DreamFactory\Core\Masking\Sheet\Said;
use DreamFactory\Core\Masking\Support\Subject;
use DreamFactory\Core\Masking\Support\Tables;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;

/**
 * For which columns it is on record why a caller gets them as they are stored (dm_yes, Decisions\YesRecords).
 *
 * A record counts as long as every column in it that is still there comes as it was said, like `still_so` of the data
 * sheet. One found later is not in it. AI sessions of a role are not told apart from it as long as both get the same:
 * then the record of the role is theirs too; otherwise they need one of their own.
 */
final class Reasons
{
    /** @var array<string,list<list<string>>>|null caller => places of each record */
    private ?array $records = null;

    /** @var array<string,array<string,true>> caller => place */
    private array $given = [];

    /** @var array<string,bool> */
    private array $same = [];

    public function __construct(private readonly Gets $gets, private readonly Reach $reach)
    {
    }

    public function has(Subject $who, string $place): bool
    {
        return isset($this->given($who)[$place])
            || ($who->ai && !$who->admin && isset($this->given($who->behind())[$place]) && $this->isLikeTheRole($who));
    }

    /** @return array<string,true> */
    private function given(Subject $who): array
    {
        $key = (string)$who->key();
        if (!isset($this->given[$key])) {
            $this->given[$key] = [];
            foreach (($this->records ??= self::records())[$key] ?? [] as $places) {
                $this->reach->load($places);
                $there = array_filter($places, fn (string $place): bool => $this->reach->column($place) !== null);
                if (array_filter($there, fn (string $place): bool => !$this->gets->column($who, $place)) === []) {
                    $this->given[$key] += array_fill_keys($there, true);
                }
            }
        }

        return $this->given[$key];
    }

    private function isLikeTheRole(Subject $ai): bool
    {
        return $this->same[(string)$ai->key()] ??= $this->compare($ai, $ai->behind());
    }

    private function compare(Subject $ai, Subject $role): bool
    {
        $places = $this->gets->places($ai);
        $this->reach->load($places);
        foreach ($this->reach->ofRole((int)$ai->roleId) as $table) {
            array_push($places, ...array_column($table['columns'], 'place'));
        }
        foreach (array_unique($places) as $place) {
            if ($this->reach->column($place) !== null && $this->gets->form($ai, $place) !== $this->gets->form($role, $place)) {
                return false;
            }
        }

        return true;
    }

    /** @return array<string,list<list<string>>> */
    private static function records(): array
    {
        $out = [];
        if (Schema::hasTable(Tables::YES)) {
            foreach (DB::table(Tables::YES)->whereNull('ended_at')->where('answer', Gets::REAL)->whereNotNull('why')->orderBy('id')->get(['who', 'service_id', 'places']) as $row) {
                $out[(string)$row->who][] = Said::places((int)$row->service_id, $row->places);
            }
        }

        return $out;
    }
}
