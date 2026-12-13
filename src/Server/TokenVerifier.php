<?php

declare(strict_types=1);

namespace FoxLogin\Server;

use FoxLogin\Application;
use FoxLogin\Discovery;
use FoxLogin\FoxLoginError;
use FoxLogin\HostPolicy;
use FoxLogin\SessionClaims;
use Firebase\JWT\Key;
use GuzzleHttp\Client;
use GuzzleHttp\ClientInterface;
use GuzzleHttp\Exception\GuzzleException;

/**
 * Verifies a session token on your backend without calling Fox Login for every request.
 * `FoxLogin\TokenVerifier` (a subclass) keeps working under its earlier name.
 *
 * The key is picked by the token's `kid`, and the token must use that key's own algorithm:
 * EdDSA (Ed25519, through ext-sodium) or ML-DSA-44. PHP has no maintained ML-DSA implementation
 * and OpenSSL's PHP binding cannot verify one, so this SDK **fails closed** on ML-DSA-44 tokens
 * (`invalid_token`, saying ML-DSA-44 is not available); it never skips the signature check.
 * Checks the issuer, expiry and not-before (60 s leeway), the subject and optionally the
 * application. A restricted token (non-empty `req` claim: a sign-in that still has
 * requirements) is refused with `403 requirements_pending`, after its signature checks out.
 */
class TokenVerifier
{
    public const ISSUER = 'https://api.foxlogin.app';
    public const EDDSA = 'EdDSA';
    public const ML_DSA_44 = 'ML-DSA-44';

    private const DEFAULT_JWKS_URL = self::ISSUER . '/.well-known/jwks.json';
    private const CACHE_TTL_SECONDS = 3600;
    private const UNKNOWN_KID_COOLDOWN_SECONDS = 30;
    private const LEEWAY_SECONDS = 60;
    private const ED25519_PUBLIC_KEY_BYTES = 32;
    private const ML_DSA_44_PUBLIC_KEY_BYTES = 1312;

    /** @var array<string, array{keys: array<string, array{alg: string, key: string}>, fetchedAt: int}> */
    private static array $cache = [];

    /**
     * @param array{
     *   jwksUrl?: string,
     *   applicationId?: string,
     *   algorithm?: string,
     *   keys?: array<string, Key>|array{keys: array<int, array<string, mixed>>}|array<int, array<string, mixed>>,
     *   httpClient?: ClientInterface,
     *   issuer?: string,
     *   discoveryUrl?: string,
     *   allowedHosts?: array<int, string>
     * } $options The key sets and the issuer come from the discovery document (`jwks_uris`:
     *   one key set per region, so a region added later verifies without an update; `issuer`),
     *   read from `discoveryUrl` (default: the `FOXLOGIN_BASE_URL` environment variable, else
     *   `https://api.foxlogin.app`); an unknown key id reads
     *   it again first (at most every 30 seconds). `jwksUrl` (one key set) and `issuer`
     *   override them; with `jwksUrl` or `keys` no document is read and the issuer is
     *   `https://api.foxlogin.app` unless `issuer` says otherwise. `algorithm` pins the application's signing algorithm (`EdDSA` or `ML-DSA-44`,
     *   as in `Application::$tokenAlg`): a token signed with the other one is refused. `keys`
     *   replaces the remote key set (a JWKS array, a list of JWKs, or Ed25519 `Key` objects by
     *   key id). `applicationId` is required by default (fox-operations#3960): every
     *   application in a region signs with the same region key, so a valid signature alone
     *   never says which application issued a token. Pass `multiApp` as `true` instead for a
     *   backend that deliberately serves more than one of your own applications and compares
     *   the audience itself.
     */
    public static function verifyToken(string $token, array $options = []): SessionClaims
    {
        $pinned = $options['algorithm'] ?? null;
        if ($pinned !== null && $pinned !== self::EDDSA && $pinned !== self::ML_DSA_44) {
            throw new FoxLoginError(0, 'invalid_option', 'algorithm must be EdDSA or ML-DSA-44.', false, null, null, ['field' => 'algorithm']);
        }

        $parts = explode('.', $token);
        if (count($parts) !== 3) {
            throw self::invalid('Malformed token.');
        }

        $header = self::decodeObject($parts[0], 'header');
        $alg = $header['alg'] ?? null;
        if ($alg !== self::EDDSA && $alg !== self::ML_DSA_44) {
            // Refused before any key or signature is looked at, alg "none" included.
            throw self::invalid("The token's algorithm is not accepted (EdDSA or ML-DSA-44 only).");
        }
        if (array_key_exists('crit', $header) || array_key_exists('b64', $header)) {
            throw self::invalid('The token uses an extension that is not supported.');
        }
        $kid = $header['kid'] ?? null;
        if (!is_string($kid) || $kid === '') {
            throw self::invalid('The token has no key id.');
        }
        if ($pinned !== null && $pinned !== $alg) {
            throw self::invalid("The application's tokens are signed with {$pinned}; this token uses {$alg}.");
        }

        $issuer = $options['issuer'] ?? self::ISSUER;
        $key = self::findKey($kid, $options, $issuer);
        if ($key['alg'] !== $alg) {
            throw self::invalid("The token's algorithm is not the algorithm of its key.");
        }

        $signature = self::decodePart($parts[2], 'signature');
        $signingInput = $parts[0] . '.' . $parts[1];
        if ($alg === self::ML_DSA_44) {
            throw self::invalid(
                'ML-DSA-44 is not available in the PHP SDK (no maintained implementation), so this token cannot be verified here; '
                . 'from your server, FoxLoginAdmin::verifyToken() has Fox Login check it.'
            );
        }
        if (strlen($signature) !== SODIUM_CRYPTO_SIGN_BYTES
            || !sodium_crypto_sign_verify_detached($signature, $signingInput, $key['key'])) {
            throw self::invalid('Signature verification failed.');
        }

        $payload = self::decodeObject($parts[1], 'payload');
        self::checkRegisteredClaims($payload, $issuer);
        $claims = SessionClaims::fromArray($payload);

        if (isset($options['applicationId'])) {
            if ($claims->audienceOrApp() !== $options['applicationId']) {
                throw new FoxLoginError(401, 'wrong_application', 'The token belongs to another application.');
            }
        } elseif (($options['multiApp'] ?? false) !== true) {
            throw new FoxLoginError(
                401,
                FoxLoginError::MISSING_APPLICATION_ID,
                'Pass the applicationId option (or multiApp: true if this backend deliberately serves more than one of your applications).'
            );
        }
        if ($claims->hasRequirements()) {
            // A restricted token of a sign-in that still owes something: never a signed-in user.
            throw self::requirementsPending($claims->req);
        }

        return $claims;
    }

    /**
     * `403 requirements_pending` (`getDetails()['requirements']`): the token belongs to a
     * sign-in that still has requirements to meet (`req` claim), so it does not sign anyone in.
     *
     * @param list<string> $requirements
     */
    public static function requirementsPending(array $requirements): FoxLoginError
    {
        return new FoxLoginError(
            403,
            FoxLoginError::REQUIREMENTS_PENDING,
            'This sign-in still has requirements to meet; the token only works for meeting them.',
            false,
            null,
            null,
            ['requirements' => $requirements]
        );
    }

    /**
     * Before a sensitive action: throws `step_up_required` (status 403, `details['factor']`
     * `password` or `mfa`) unless the verified claims show a recent enough sign-in (`maxAge`
     * seconds since `auth_time`) and, with `mfa` or `mfaMaxAge`, a second factor (`mfaMaxAge`
     * seconds since `mfa_time`). Send it to the client, which calls `FoxLogin::stepUp()` and
     * sends the request again. A token without `auth_time` is not fresh.
     *
     * @param array{maxAge?: int, mfa?: bool, mfaMaxAge?: int} $options
     */
    public static function requireFreshAuth(SessionClaims $claims, array $options): void
    {
        $now = time();
        if (isset($options['maxAge']) && !self::recent($claims->authTime, (int) $options['maxAge'], $now)) {
            throw self::stepUp('password', 'Confirm it is you to continue.');
        }
        if (($options['mfa'] ?? false) === true || isset($options['mfaMaxAge'])) {
            if (!$claims->mfa) {
                throw self::stepUp('mfa', 'This action needs two-factor authentication.');
            }
            if (isset($options['mfaMaxAge']) && !self::recent($claims->mfaTime, (int) $options['mfaMaxAge'], $now)) {
                throw self::stepUp('mfa', 'Confirm your two-factor code to continue.');
            }
        }
    }

    private static function recent(?int $at, int $limit, int $now): bool
    {
        return $at !== null && $at > 0 && $now - $at <= $limit;
    }

    private static function stepUp(string $factor, string $message): FoxLoginError
    {
        return new FoxLoginError(403, 'step_up_required', $message, false, null, null, ['factor' => $factor]);
    }

    /**
     * Parses a JSON Web Key Set into verification keys of both kinds, by key id: Ed25519
     * (`kty` `OKP`, `crv` `Ed25519`, `x`) and ML-DSA-44 (`kty` `AKP`, `alg` `ML-DSA-44`, `pub`).
     * Keys of other kinds, keys not for signing and malformed keys are left out.
     *
     * @param array<string, mixed>|array<int, array<string, mixed>> $jwks a key set or a list of keys
     * @return array<string, array{alg: string, key: string}>
     */
    public static function parseJwks(array $jwks): array
    {
        $list = isset($jwks['keys']) && is_array($jwks['keys']) ? $jwks['keys'] : (array_is_list($jwks) ? $jwks : []);
        $result = [];
        foreach ($list as $jwk) {
            if (!is_array($jwk)) {
                continue;
            }
            $kid = $jwk['kid'] ?? null;
            if (!is_string($kid) || $kid === '' || (array_key_exists('use', $jwk) && $jwk['use'] !== 'sig')) {
                continue;
            }
            $kty = $jwk['kty'] ?? null;
            $alg = $jwk['alg'] ?? null;
            if ($kty === 'OKP' && ($jwk['crv'] ?? null) === 'Ed25519'
                && (!array_key_exists('alg', $jwk) || $alg === self::EDDSA || $alg === 'Ed25519')) {
                $raw = is_string($jwk['x'] ?? null) ? self::base64UrlDecode($jwk['x']) : null;
                if ($raw !== null && strlen($raw) === self::ED25519_PUBLIC_KEY_BYTES) {
                    $result[$kid] = ['alg' => self::EDDSA, 'key' => $raw];
                }
            } elseif ($kty === 'AKP' && $alg === self::ML_DSA_44) {
                $raw = is_string($jwk['pub'] ?? null) ? self::base64UrlDecode($jwk['pub']) : null;
                if ($raw !== null && strlen($raw) === self::ML_DSA_44_PUBLIC_KEY_BYTES) {
                    $result[$kid] = ['alg' => self::ML_DSA_44, 'key' => $raw];
                }
            }
        }
        return $result;
    }

    /**
     * @param array<string, mixed> $options
     * @return array{alg: string, key: string}
     */
    private static function findKey(string $kid, array $options, string &$issuer): array
    {
        if (isset($options['keys'])) {
            $keys = self::injectedKeys($options['keys']);
            if (!isset($keys[$kid])) {
                throw self::invalid('Unknown key id.');
            }
            return $keys[$kid];
        }
        if (isset($options['jwksUrl'])) {
            return self::keyAt($options['jwksUrl'], $kid, $options['httpClient'] ?? null) ?? throw self::invalid('Unknown key id.');
        }

        // The key set of every region the discovery document lists, and its issuer.
        $http = $options['httpClient'] ?? (self::$defaultHttp ??= new Client());
        // Explicit option wins; then FOXLOGIN_BASE_URL; then the built-in host.
        $explicit = isset($options['discoveryUrl']) && $options['discoveryUrl'] !== '' ? $options['discoveryUrl'] : null;
        $env = $explicit === null ? Discovery::envBaseUrl() : null;
        $discovery = Discovery::shared(
            $explicit ?? $env ?? Discovery::DEFAULT_BASE_URL,
            new HostPolicy([$explicit, $env], $options['allowedHosts'] ?? []),
            $http
        );
        $doc = $discovery->get();
        $key = self::keyIn($doc['jwks_uris'], $kid, $http);
        if ($key === null) {
            // A key of a region added later: read the document again, then its key sets.
            $discovery->refreshIfOlder(self::UNKNOWN_KID_COOLDOWN_SECONDS);
            $doc = $discovery->current();
            $key = self::keyIn($doc['jwks_uris'], $kid, $http);
        }
        $issuer = $options['issuer'] ?? $doc['issuer'];
        return $key ?? throw self::invalid('Unknown key id.');
    }

    private static ?Client $defaultHttp = null;

    /**
     * The key in any of these key sets. A key set that cannot be read is skipped; when none
     * holds the key and one could not be read, that error is thrown.
     *
     * @param array<int, string> $urls
     * @return array{alg: string, key: string}|null
     */
    private static function keyIn(array $urls, string $kid, ClientInterface $http): ?array
    {
        $error = null;
        foreach ($urls !== [] ? $urls : [self::DEFAULT_JWKS_URL] as $url) {
            try {
                $key = self::keyAt($url, $kid, $http);
            } catch (FoxLoginError $e) {
                $error ??= $e;
                continue;
            }
            if ($key !== null) {
                return $key;
            }
        }
        if ($error !== null) {
            throw $error;
        }
        return null;
    }

    /**
     * The key of one key set: cached for an hour; an unknown kid fetches it again, but not more
     * often than every 30 seconds (tokens with made-up key ids must not make us hammer the JWKS
     * endpoint).
     *
     * @return array{alg: string, key: string}|null
     */
    private static function keyAt(string $url, string $kid, ?ClientInterface $http): ?array
    {
        $now = time();
        $cached = self::$cache[$url] ?? null;
        if ($cached !== null && $now - $cached['fetchedAt'] < self::CACHE_TTL_SECONDS) {
            if (isset($cached['keys'][$kid])) {
                return $cached['keys'][$kid];
            }
            if ($now - $cached['fetchedAt'] < self::UNKNOWN_KID_COOLDOWN_SECONDS) {
                return null;
            }
        }
        $keys = self::fetchKeys($url, $http);
        self::$cache[$url] = ['keys' => $keys, 'fetchedAt' => time()];
        return $keys[$kid] ?? null;
    }

    /**
     * @param mixed $keys
     * @return array<string, array{alg: string, key: string}>
     */
    private static function injectedKeys(mixed $keys): array
    {
        if (!is_array($keys)) {
            return [];
        }
        if (isset($keys['keys']) || array_is_list($keys)) {
            return self::parseJwks($keys);
        }
        $result = [];
        foreach ($keys as $kid => $key) {
            if ($key instanceof Key && $key->getAlgorithm() === self::EDDSA) {
                // firebase/php-jwt keeps an Ed25519 public key as standard base64.
                $raw = base64_decode((string) $key->getKeyMaterial(), true);
                if ($raw !== false && strlen($raw) === self::ED25519_PUBLIC_KEY_BYTES) {
                    $result[(string) $kid] = ['alg' => self::EDDSA, 'key' => $raw];
                }
            }
        }
        return $result;
    }

    /**
     * @return array<string, array{alg: string, key: string}>
     */
    private static function fetchKeys(string $jwksUrl, ?ClientInterface $httpClient): array
    {
        $client = $httpClient ?? new Client();
        try {
            $response = $client->request('GET', $jwksUrl, ['headers' => ['Accept' => 'application/json'], 'http_errors' => false]);
        } catch (GuzzleException $e) {
            throw new FoxLoginError(0, 'jwks_fetch_failed', 'Could not fetch the JSON Web Key Set: ' . $e->getMessage(), true);
        }
        $status = $response->getStatusCode();
        if ($status !== 200) {
            throw new FoxLoginError($status, 'jwks_fetch_failed', "The JWKS endpoint returned HTTP {$status}.", $status >= 500);
        }
        $jwks = json_decode((string) $response->getBody(), true);
        if (!is_array($jwks)) {
            throw new FoxLoginError(0, 'jwks_fetch_failed', 'The JSON Web Key Set is not valid JSON.');
        }
        return self::parseJwks($jwks);
    }

    /**
     * @param array<string, mixed> $payload
     */
    private static function checkRegisteredClaims(array $payload, string $issuer = self::ISSUER): void
    {
        $now = time();
        if (($payload['iss'] ?? null) !== $issuer) {
            throw self::invalid('Unexpected issuer.');
        }
        $exp = $payload['exp'] ?? null;
        if (!is_int($exp)) {
            throw self::invalid('The token has no expiry.');
        }
        if ($now - self::LEEWAY_SECONDS >= $exp) {
            throw self::invalid('Token has expired.');
        }
        if (array_key_exists('nbf', $payload)) {
            $nbf = $payload['nbf'];
            if (!is_int($nbf) || $nbf - self::LEEWAY_SECONDS > $now) {
                throw self::invalid('The token is not valid yet.');
            }
        }
        $sub = $payload['sub'] ?? null;
        if (!is_string($sub) || $sub === '') {
            throw self::invalid('The token has no subject.');
        }
    }

    /**
     * @return array<string, mixed>
     */
    private static function decodeObject(string $part, string $what): array
    {
        $decoded = json_decode(self::decodePart($part, $what), true);
        if (!is_array($decoded) || ($decoded !== [] && array_is_list($decoded))) {
            throw self::invalid("Malformed token {$what}.");
        }
        return $decoded;
    }

    private static function decodePart(string $part, string $what): string
    {
        $raw = self::base64UrlDecode($part);
        if ($raw === null) {
            throw self::invalid("Malformed token {$what}.");
        }
        return $raw;
    }

    private static function base64UrlDecode(string $s): ?string
    {
        if (preg_match('/^[A-Za-z0-9_-]*$/', $s) !== 1) {
            return null;
        }
        $decoded = base64_decode(strtr($s, '-_', '+/') . str_repeat('=', (4 - strlen($s) % 4) % 4), true);
        return $decoded === false ? null : $decoded;
    }

    private static function invalid(string $message): FoxLoginError
    {
        return new FoxLoginError(401, 'invalid_token', $message);
    }

    /** Clears the in-memory JWKS cache. For tests. */
    public static function clearCache(): void
    {
        self::$cache = [];
    }

    /**
     * Makes the cached key set of `$jwksUrl` older by `$seconds`. For tests of the refetch
     * cooldown and the cache lifetime.
     *
     * @internal
     */
    public static function ageCache(string $jwksUrl, int $seconds): void
    {
        if (isset(self::$cache[$jwksUrl])) {
            self::$cache[$jwksUrl]['fetchedAt'] -= $seconds;
        }
    }
}
