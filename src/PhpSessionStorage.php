<?php

declare(strict_types=1);

namespace FoxLogin;

/**
 * Keeps the session in PHP's native `$_SESSION` superglobal. Start the session (`session_start()`)
 * before using this storage. Good for server-rendered apps that keep one Fox Login session per
 * visitor's PHP session.
 */
final class PhpSessionStorage implements SessionStorage
{
    public function get(string $key): ?string
    {
        $value = $_SESSION[$key] ?? null;
        return is_string($value) ? $value : null;
    }

    public function set(string $key, string $value): void
    {
        $_SESSION[$key] = $value;
    }

    public function remove(string $key): void
    {
        unset($_SESSION[$key]);
    }
}
