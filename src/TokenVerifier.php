<?php

declare(strict_types=1);

namespace FoxLogin;

/**
 * Token verification under its earlier name: everything is in `FoxLogin\Server\TokenVerifier`,
 * the name to use in new code. Both share one JWKS cache.
 */
final class TokenVerifier extends Server\TokenVerifier
{
}
