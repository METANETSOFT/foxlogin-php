<?php

declare(strict_types=1);

namespace FoxLogin\Laravel\Middleware;

use Closure;
use FoxLogin\FoxLoginError;
use FoxLogin\Server\RequestAuth;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

/**
 * `foxlogin.fresh:300` or `foxlogin.fresh:300,mfa` (after `foxlogin.auth`): answers 403
 * `step_up_required` (`details.factor` `password` or `mfa`) unless the user authenticated within
 * that many seconds (and, with `mfa`, passed a second factor in this session).
 */
class RequireFreshAuth
{
    public function handle(Request $request, Closure $next, string $maxAge = '', string $mfa = ''): Response
    {
        $options = [];
        if ($maxAge !== '') {
            $options['maxAge'] = (int) $maxAge;
        }
        if ($mfa === 'mfa') {
            $options['mfa'] = true;
        }
        try {
            RequestAuth::requireFreshAuth($request->attributes->get(Authenticate::ATTRIBUTE), $options);
        } catch (FoxLoginError $e) {
            return Authenticate::errorResponse($e);
        }
        return $next($request);
    }
}
