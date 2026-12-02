<?php

declare(strict_types=1);

namespace FoxLogin;

/** Where the session (refresh token, access token and user) is kept between requests. */
interface SessionStorage
{
    public function get(string $key): ?string;

    public function set(string $key, string $value): void;

    public function remove(string $key): void;
}
