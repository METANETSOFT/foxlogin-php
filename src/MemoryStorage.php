<?php

declare(strict_types=1);

namespace FoxLogin;

/** Keeps the session in memory only: gone when the process ends. The safe default. */
final class MemoryStorage implements SessionStorage
{
    /** @var array<string, string> */
    private array $values = [];

    public function get(string $key): ?string
    {
        return $this->values[$key] ?? null;
    }

    public function set(string $key, string $value): void
    {
        $this->values[$key] = $value;
    }

    public function remove(string $key): void
    {
        unset($this->values[$key]);
    }
}
