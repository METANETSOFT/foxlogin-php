<?php

declare(strict_types=1);

namespace FoxLogin\Laravel\Middleware;

use Closure;
use FoxLogin\FoxLoginError;
use FoxLogin\Server\RequestAuth;
use Illuminate\Contracts\Config\Repository;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

/**
 * `foxlogin.auth`: answers 401 (`{"error": {"code", "message"}}`) without a valid token, 403
 * for a restricted token; else puts the claims on the request (`$request->foxUser()`) and goes
 * on.
 */
class Authenticate
{
    /** The request attribute the verified `SessionClaims` are stored under. */
    public const ATTRIBUTE = 'foxUser';

    public function __construct(private readonly Repository $config)
    {
    }

    public function handle(Request $request, Closure $next): Response
    {
        try {
            $claims = RequestAuth::authenticate($this->token($request), AuthOptions::from($this->config));
        } catch (FoxLoginError $e) {
            if ($this->optional()) {
                $request->attributes->set(self::ATTRIBUTE, null);
                return $next($request);
            }
            return self::errorResponse($e);
        }
        $request->attributes->set(self::ATTRIBUTE, $claims);
        return $next($request);
    }

    protected function optional(): bool
    {
        return false;
    }

    private function token(Request $request): ?string
    {
        $options = AuthOptions::from($this->config);
        // The raw Cookie header first: a cookie your frontend set is not encrypted by Laravel,
        // so EncryptCookies would turn it into null in $request->cookies.
        $token = RequestAuth::token($request->headers->get('Authorization'), $request->headers->get('Cookie'), $options);
        $name = RequestAuth::cookieName($options);
        if ($token === null && $name !== null) {
            $value = $request->cookies->get($name);
            $token = is_string($value) && $value !== '' ? $value : null;
        }
        return $token;
    }

    /** @internal */
    public static function errorResponse(FoxLoginError $e): JsonResponse
    {
        return new JsonResponse(RequestAuth::errorBody($e), RequestAuth::status($e));
    }
}
