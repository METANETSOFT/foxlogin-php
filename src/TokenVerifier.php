<?php

declare(strict_types=1);

namespace FoxLogin;

use Firebase\JWT\JWK;
use Firebase\JWT\JWT;
use Firebase\JWT\Key;
use GuzzleHttp\Client;
use GuzzleHttp\ClientInterface;

/**
 * Verifies a session token on your backend without calling Fox Login for every request.
 * EdDSA (Ed25519) only; checks issuer, expiry (60 s leeway) and optionally the application.
 */
final class TokenVerifier
{
    public const ISSUER = 'https://api.foxlogin.app';
    private const DEFAULT_JWKS_URL = self::ISSUER . '/.well-known/jwks.json';
    private const CACHE_TTL_SECONDS = 3600;

    /** @var array<string, array{keys: array<string, Key>, fetchedAt: int}> */
    private static array $cache = [];

    /**
     * @param array{
     *   jwksUrl?: string,
     *   applicationId?: string,
     *   keys?: array<string, Key>|array{keys: array<int, array<string, mixed>>},
     *   httpClient?: ClientInterface
     * } $options
     */
    public static function verifyToken(string $token, array $options = []): SessionClaims
    {
        $jwksUrl = $options['jwksUrl'] ?? self::DEFAULT_JWKS_URL;

        $headerRaw = self::decodeHeader($token);
        $alg = $headerRaw['alg'] ?? null;
        $kid = $headerRaw['kid'] ?? null;

        if ($alg !== 'EdDSA') {
            throw new FoxLoginError(401, 'invalid_token', 'Only EdDSA (Ed25519) tokens are accepted.');
        }

        $keys = isset($options['keys'])
            ? self::resolveInjectedKeys($options['keys'])
            : self::resolveRemoteKeys($jwksUrl, is_string($kid) ? $kid : null, $options['httpClient'] ?? null);

        if ($kid === null || !isset($keys[$kid])) {
            throw new FoxLoginError(401, 'invalid_token', 'Unknown key id.');
        }

        $previousLeeway = JWT::$leeway;
        JWT::$leeway = 60;
        try {
            $payload = JWT::decode($token, $keys[$kid]);
        } catch (\Throwable $e) {
            throw new FoxLoginError(401, 'invalid_token', $e->getMessage());
        } finally {
            JWT::$leeway = $previousLeeway;
        }

        $claims = SessionClaims::fromArray((array) $payload);

        if ($claims->iss !== self::ISSUER) {
            throw new FoxLoginError(401, 'invalid_token', 'Unexpected issuer.');
        }

        if (isset($options['applicationId']) && $claims->app !== $options['applicationId']) {
            throw new FoxLoginError(401, 'wrong_application', 'The token belongs to another application.');
        }

        return $claims;
    }

    /**
     * @return array{alg?: string, kid?: string}
     */
    private static function decodeHeader(string $token): array
    {
        $parts = explode('.', $token);
        if (count($parts) !== 3) {
            throw new FoxLoginError(401, 'invalid_token', 'Malformed token.');
        }
        $decoded = base64_decode(str_pad(strtr($parts[0], '-_', '+/'), (int) (4 * ceil(strlen($parts[0]) / 4)), '=', STR_PAD_RIGHT), true);
        $header = $decoded !== false ? json_decode($decoded, true) : null;
        return is_array($header) ? $header : [];
    }

    /**
     * @param array<string, Key>|array{keys: array<int, array<string, mixed>>} $keys
     * @return array<string, Key>
     */
    private static function resolveInjectedKeys(array $keys): array
    {
        if (isset($keys['keys']) && is_array($keys['keys'])) {
            /** @var array<string, Key> $parsed */
            $parsed = JWK::parseKeySet($keys);
            return $parsed;
        }

        /** @var array<string, Key> $keys */
        return $keys;
    }

    /**
     * @return array<string, Key>
     */
    private static function resolveRemoteKeys(string $jwksUrl, ?string $kid, ?ClientInterface $httpClient): array
    {
        $cached = self::$cache[$jwksUrl] ?? null;
        $fresh = $cached !== null && (time() - $cached['fetchedAt']) < self::CACHE_TTL_SECONDS;

        if ($fresh && $kid !== null && isset($cached['keys'][$kid])) {
            return $cached['keys'];
        }

        if ($fresh && $cached !== null && $kid === null) {
            return $cached['keys'];
        }

        // No cache, expired cache, or an unknown kid: fetch (or refetch) once.
        $keys = self::fetchKeys($jwksUrl, $httpClient);
        self::$cache[$jwksUrl] = ['keys' => $keys, 'fetchedAt' => time()];
        return $keys;
    }

    /**
     * @return array<string, Key>
     */
    private static function fetchKeys(string $jwksUrl, ?ClientInterface $httpClient): array
    {
        $client = $httpClient ?? new Client();
        $response = $client->request('GET', $jwksUrl, ['headers' => ['Accept' => 'application/json']]);
        $body = (string) $response->getBody();
        $jwks = json_decode($body, true);
        if (!is_array($jwks) || !isset($jwks['keys'])) {
            throw new FoxLoginError(401, 'invalid_token', 'Could not load the JSON Web Key Set.');
        }
        /** @var array<string, Key> $parsed */
        $parsed = JWK::parseKeySet($jwks);
        return $parsed;
    }

    /** Clears the in-memory JWKS cache. For tests. */
    public static function clearCache(): void
    {
        self::$cache = [];
    }
}
