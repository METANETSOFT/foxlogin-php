<?php

declare(strict_types=1);

namespace FoxLogin\Laravel\Middleware;

use Closure;
use FoxLogin\FoxLoginError;
use FoxLogin\Server\RequestAuth;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

/**
 * `foxlogin.label:role,admin,editor` (after `foxlogin.auth`): answers 403 `forbidden` unless
 * the token's label `role` is (or contains) `admin` or `editor`. With only the key
 * (`foxlogin.label:beta`) the label must be there at all.
 */
class RequireLabel
{
    public function handle(Request $request, Closure $next, string $key, string ...$values): Response
    {
        try {
            RequestAuth::requireLabel($request->attributes->get(Authenticate::ATTRIBUTE), $key, array_values($values));
        } catch (FoxLoginError $e) {
            return Authenticate::errorResponse($e);
        }
        return $next($request);
    }
}
