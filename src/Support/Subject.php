<?php

namespace DreamFactory\Core\Masking\Support;

/**
 * Whom a question about masked or real values is about: an administrator (by user id) or a role,
 * coming in as an AI session or not. A caller with neither is a script or a scheduler task.
 */
final class Subject
{
    /** What single columns of new keys and scripts are stored under. */
    public const NEW_KEYS = 'new';

    private function __construct(
        public readonly bool $admin,
        public readonly ?int $adminId,
        public readonly ?int $roleId,
        public readonly bool $ai,
    ) {
    }

    public static function role(?int $roleId, bool $ai = false): self
    {
        return new self(false, null, $roleId, $ai);
    }

    public static function admin(?int $adminId, bool $ai = false): self
    {
        return new self(true, $adminId, null, $ai);
    }

    /** The person or the role an AI session works for; anybody else is itself. */
    public function behind(): self
    {
        return $this->ai ? new self($this->admin, $this->adminId, $this->roleId, false) : $this;
    }

    /** Neither an administrator nor a role: a script. It gets what new keys get. */
    public function isNobody(): bool
    {
        return !$this->admin && $this->roleId === null;
    }

    /** The name what is set for this caller is stored under; null for a caller nothing can be set for. */
    public function key(): ?string
    {
        if ($this->isNobody()) {
            return $this->ai ? null : self::NEW_KEYS;
        }

        return ($this->admin ? 'admins' : 'role:' . $this->roleId) . ($this->ai ? ':ai' : '');
    }

    /** The caller such a name stands for; null when it is not one. */
    public static function fromKey(string $key): ?self
    {
        if ($key === self::NEW_KEYS) {
            return self::role(null);
        }
        if (preg_match('/^(?:admins|role:([1-9]\d{0,9}))(:ai)?$/D', $key, $m) !== 1) {
            return null;
        }
        $ai = ($m[2] ?? '') !== '';

        return ($m[1] ?? '') === '' ? self::admin(null, $ai) : self::role((int)$m[1], $ai);
    }

    /** An administrator is asked about as an administrator, also with the key of a role. */
    public static function of(Caller $caller): self
    {
        return $caller->isSysAdmin() ? self::admin($caller->userId(), $caller->isAi()) : self::role($caller->roleId(), $caller->isAi());
    }
}
