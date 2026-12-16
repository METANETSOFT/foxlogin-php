<?php

declare(strict_types=1);

namespace FoxLogin\Server;

use FoxLogin\FoxLoginError;
use FoxLogin\SessionClaims;

/**
 * Reading and verifying the access token of an incoming request, shared by the framework
 * integrations (`FoxLogin\Laravel`, `FoxLogin\Symfony`) and usable from any other framework.
 * Plain PHP: it takes header values, not a framework's request object.
 *
 * The token is read from `Authorization: Bearer …`, else from the `foxlogin_token` cookie.
 * Errors are answered as `{"error": {"code", "message"}}`, the shape of Fox Login's own errors.
 */
final class RequestAuth
{
    /** The cookie the access token is read from when there is no `Authorization` header. */
    public const DEFAULT_COOKIE = 'foxlogin_token';

    /** The token of an `Authorization: Bearer <token>` header value, or null. */
    public static function bearerToken(?string $header): ?string
    {
        if ($header === null || preg_match('/^Bearer[ \t]+([A-Za-z0-9._~+\/-]+=*)[ \t]*$/i', $header, $m) !== 1) {
            return null;
        }
        return $m[1];
    }

    /** The value of one cookie of a `Cookie` header, or null. */
    public static function cookie(?string $header, string $name): ?string
    {
        if ($header === null || $header === '') {
            return null;
        }
        foreach (explode(';', $header) as $part) {
            $i = strpos($part, '=');
            if ($i === false || trim(substr($part, 0, $i)) !== $name) {
                continue;
            }
            $value = trim(substr($part, $i + 1));
            if (strlen($value) >= 2 && $value[0] === '"' && $value[strlen($value) - 1] === '"') {
                $value = substr($value, 1, -1);
            }
            $value = rawurldecode($value);
            return $value === '' ? null : $value;
        }
        return null;
    }

    /**
     * The access token of a request: the `Authorization` header first, then the cookie
     * (`cookieName`, default `foxlogin_token`; `false` reads the header only).
     *
     * @param array<string, mixed> $options
     */
    public static function token(?string $authorization, ?string $cookieHeader, array $options = []): ?string
    {
        $token = self::bearerToken($authorization);
        if ($token !== null) {
            return $token;
        }
        $name = self::cookieName($options);
        return $name === null ? null : self::cookie($cookieHeader, $name);
    }

    /**
     * The cookie the token is read from (`cookieName`, default `foxlogin_token`), or null when
     * `cookieName` is `false` (header only).
     *
     * @param array<string, mixed> $options
     */
    public static function cookieName(array $options = []): ?string
    {
        $name = $options['cookieName'] ?? self::DEFAULT_COOKIE;
        return $name === false || $name === '' ? null : (string) $name;
    }

    /**
     * Verifies the token with `TokenVerifier::verifyToken()` and its options (`applicationId`
     * or `multiApp`, `algorithm`, `keys`, …). Throws `FoxLoginError`: `401 signed_out` without a
     * token, `401 invalid_token` / `wrong_application` for a bad one, `403
     * requirements_pending` for a restricted token.
     *
     * @param array<string, mixed> $options
     */
    public static function authenticate(?string $token, array $options = []): SessionClaims
    {
        if ($token === null || $token === '') {
            throw self::signedOut();
        }
        unset($options['cookieName']);
        try {
            return TokenVerifier::verifyToken($token, $options);
        } catch (FoxLoginError $e) {
            throw $e;
        } catch (\Throwable $e) {
            throw new FoxLoginError(401, 'invalid_token', 'Invalid token.');
        }
    }

    /**
     * Whether the claims carry label `$key` with one of `$values` (a single value or a list
     * containing it). With no values: whether the label is there at all.
     *
     * @param list<string> $values
     */
    public static function hasLabel(?SessionClaims $claims, string $key, array $values = []): bool
    {
        if ($claims === null || !array_key_exists($key, $claims->labels)) {
            return false;
        }
        if ($values === []) {
            return true;
        }
        $have = $claims->labels[$key];
        $have = is_array($have) ? $have : [$have];
        foreach ($values as $want) {
            if (in_array($want, $have, true)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Throws `401 signed_out` without claims and `403 forbidden` unless they carry the label.
     *
     * @param list<string> $values
     */
    public static function requireLabel(?SessionClaims $claims, string $key, array $values = []): void
    {
        if ($claims === null) {
            throw self::signedOut();
        }
        if (!self::hasLabel($claims, $key, $values)) {
            throw self::forbidden();
        }
    }

    /**
     * Throws `401 signed_out` without claims and `403 step_up_required` unless the user
     * authenticated recently or strongly enough (`TokenVerifier::requireFreshAuth()`).
     *
     * @param array{maxAge?: int, mfa?: bool, mfaMaxAge?: int} $options
     */
    public static function requireFreshAuth(?SessionClaims $claims, array $options): void
    {
        if ($claims === null) {
            throw self::signedOut();
        }
        TokenVerifier::requireFreshAuth($claims, $options);
    }

    /** `401 signed_out`: the request carries no token. */
    public static function signedOut(): FoxLoginError
    {
        return new FoxLoginError(401, 'signed_out', 'Sign in first.');
    }

    /** `403 forbidden`: the user lacks a required label. */
    public static function forbidden(): FoxLoginError
    {
        return new FoxLoginError(403, 'forbidden', 'You do not have access to this.');
    }

    /** The HTTP status to answer an error with (401 when it carries none). */
    public static function status(FoxLoginError $e): int
    {
        return $e->getStatus() > 0 ? $e->getStatus() : 401;
    }

    /**
     * The JSON body of an error answer: `{"error": {"code", "message"}}`, plus `details` when
     * the error has any.
     *
     * @return array{error: array<string, mixed>}
     */
    public static function errorBody(FoxLoginError $e): array
    {
        $error = ['code' => $e->getErrorCode(), 'message' => $e->getMessage()];
        if ($e->getDetails() !== []) {
            $error['details'] = $e->getDetails();
        }
        return ['error' => $error];
    }
}
