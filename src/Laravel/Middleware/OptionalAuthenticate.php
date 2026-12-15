<?php

declare(strict_types=1);

namespace FoxLogin\Laravel\Middleware;

/** `foxlogin.optional`: puts the claims on the request, or null without a valid token; never answers. */
class OptionalAuthenticate extends Authenticate
{
    protected function optional(): bool
    {
        return true;
    }
}
