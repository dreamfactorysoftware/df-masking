<?php

namespace DreamFactory\Core\Masking\Support;

/** Hands out what the entries of one change keep for taking it back: everything to the first, its name to all. */
final class UndoNote
{
    private readonly string $change;

    private bool $kept = false;

    public function __construct(private readonly array $what, private readonly array $common)
    {
        $this->change = bin2hex(random_bytes(8));
    }

    /** For the meta of the next entry. */
    public function meta(): array
    {
        if ($this->what === []) {
            return $this->common;
        }
        $first = !$this->kept;
        $this->kept = true;

        return [Undo::META => ['change' => $this->change] + ($first ? $this->what : [])] + $this->common;
    }
}
