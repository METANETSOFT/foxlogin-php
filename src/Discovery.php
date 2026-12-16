<?php

declare(strict_types=1);

namespace FoxLogin;

use GuzzleHttp\ClientInterface;
use GuzzleHttp\Exception\GuzzleException;

/**
 * The discovery document (SDK contract 0.11): `GET /.well-known/foxlogin-configuration` says
 * which regions exist, their hosts, the key sets, and the method, path and kind of server of
 * every operation. The SDK reads it so that a region or path added later is reached without
 * updating the package.
 *
 * The document is read on first use and kept in memory (and, for the end-user client, in its
 * session storage) for its `max-age`. After that it is revalidated with `If-None-Match`
 * (`304` keeps the copy); PHP has no background work, so this happens in the call that finds
 * the copy stale. A read that fails, or a document that fails the checks, never fails a call:
 * the last good copy is used, and without one the built-in hosts and paths.
 */
final class Discovery
{
    public const PATH = '/.well-known/foxlogin-configuration';
    public const DEFAULT_BASE_URL = 'https://api.foxlogin.app';
    /** The environment variable that overrides the deployment's base URL (e.g. staging). */
    public const BASE_URL_ENV = 'FOXLOGIN_BASE_URL';
    private const DEFAULT_MAX_AGE = 300;
    /** A failed read is not repeated for this long (not in the spec). */
    private const RETRY_AFTER_FAILURE = 60;
    private const FETCH_TIMEOUT = 5.0;

    /** The operations this package wraps, with today's paths. */
    public const BUILTIN_OPERATIONS = [
        'applications.create' => ['method' => 'POST', 'path' => '/v1/applications', 'server' => 'management'],
        'applications.get' => ['method' => 'GET', 'path' => '/v1/applications/{app_id}', 'server' => 'management'],
        'applications.list' => ['method' => 'GET', 'path' => '/v1/applications', 'server' => 'management'],
        'applications.providers.get' => ['method' => 'GET', 'path' => '/v1/applications/{app_id}/providers/{provider}', 'server' => 'management'],
        'applications.providers.list' => ['method' => 'GET', 'path' => '/v1/applications/{app_id}/providers', 'server' => 'management'],
        'applications.providers.set' => ['method' => 'PUT', 'path' => '/v1/applications/{app_id}/providers/{provider}', 'server' => 'management'],
        'applications.tokens.verify' => ['method' => 'POST', 'path' => '/v1/applications/{app_id}/tokens/verify', 'server' => 'management'],
        'applications.update' => ['method' => 'PATCH', 'path' => '/v1/applications/{app_id}', 'server' => 'management'],
        'client.app' => ['method' => 'GET', 'path' => '/v1/client/app', 'server' => 'region'],
        'client.check' => ['method' => 'POST', 'path' => '/v1/client/check', 'server' => 'region'],
        'client.hosted.authorize' => ['method' => 'POST', 'path' => '/v1/client/hosted/authorize', 'server' => 'region'],
        'client.hosted.token' => ['method' => 'POST', 'path' => '/v1/client/hosted/token', 'server' => 'region'],
        'client.invitations.accept' => ['method' => 'POST', 'path' => '/v1/client/invitations/accept', 'server' => 'region'],
        'client.invitations.lookup' => ['method' => 'POST', 'path' => '/v1/client/invitations/lookup', 'server' => 'region'],
        'client.ip' => ['method' => 'GET', 'path' => '/v1/client/ip', 'server' => 'region'],
        'client.locate' => ['method' => 'POST', 'path' => '/v1/client/locate', 'server' => 'region'],
        'client.mfa.sms.enable' => ['method' => 'POST', 'path' => '/v1/client/mfa/sms/enable', 'server' => 'region'],
        'client.mfa.sms.remove' => ['method' => 'POST', 'path' => '/v1/client/mfa/sms/remove', 'server' => 'region'],
        'client.mfa.sms.send' => ['method' => 'POST', 'path' => '/v1/client/mfa/sms/send', 'server' => 'region'],
        'client.mfa.sms.setup' => ['method' => 'POST', 'path' => '/v1/client/mfa/sms/setup', 'server' => 'region'],
        'client.mfa.totp.disable' => ['method' => 'POST', 'path' => '/v1/client/mfa/totp/disable', 'server' => 'region'],
        'client.mfa.totp.enable' => ['method' => 'POST', 'path' => '/v1/client/mfa/totp/enable', 'server' => 'region'],
        'client.mfa.totp.setup' => ['method' => 'POST', 'path' => '/v1/client/mfa/totp/setup', 'server' => 'region'],
        'client.oauth.complete' => ['method' => 'POST', 'path' => '/v1/client/oauth/complete', 'server' => 'region'],
        'client.oauth.link' => ['method' => 'POST', 'path' => '/v1/client/oauth/link', 'server' => 'region'],
        'client.oauth.link.start' => ['method' => 'POST', 'path' => '/v1/client/oauth/link/start', 'server' => 'region'],
        'client.oauth.token' => ['method' => 'POST', 'path' => '/v1/client/oauth/token', 'server' => 'region'],
        'client.passkeys.delete' => ['method' => 'DELETE', 'path' => '/v1/client/passkeys/{passkey_id}', 'server' => 'region'],
        'client.passkeys.list' => ['method' => 'GET', 'path' => '/v1/client/passkeys', 'server' => 'region'],
        'client.passkeys.register.finish' => ['method' => 'POST', 'path' => '/v1/client/passkeys/register/finish', 'server' => 'region'],
        'client.passkeys.register.start' => ['method' => 'POST', 'path' => '/v1/client/passkeys/register/start', 'server' => 'region'],
        'client.passkeys.update' => ['method' => 'PATCH', 'path' => '/v1/client/passkeys/{passkey_id}', 'server' => 'region'],
        'client.password.change' => ['method' => 'POST', 'path' => '/v1/client/password', 'server' => 'region'],
        'client.password_reset' => ['method' => 'POST', 'path' => '/v1/client/password_reset', 'server' => 'region'],
        'client.password_reset.confirm' => ['method' => 'POST', 'path' => '/v1/client/password_reset/confirm', 'server' => 'region'],
        'client.password_reset.link.check' => ['method' => 'POST', 'path' => '/v1/client/password_reset/link/check', 'server' => 'region'],
        'client.password_reset.link.confirm' => ['method' => 'POST', 'path' => '/v1/client/password_reset/link/confirm', 'server' => 'region'],
        'client.profile.get' => ['method' => 'GET', 'path' => '/v1/client/profile', 'server' => 'region'],
        'client.profile.update' => ['method' => 'PATCH', 'path' => '/v1/client/profile', 'server' => 'region'],
        'client.sessions.list' => ['method' => 'GET', 'path' => '/v1/client/sessions', 'server' => 'region'],
        'client.sessions.revoke' => ['method' => 'DELETE', 'path' => '/v1/client/sessions/{session_id}', 'server' => 'region'],
        'client.sessions.revoke_others' => ['method' => 'POST', 'path' => '/v1/client/sessions/revoke_others', 'server' => 'region'],
        'client.sign_in' => ['method' => 'POST', 'path' => '/v1/client/sign_in', 'server' => 'region'],
        'client.sign_in.email_code' => ['method' => 'POST', 'path' => '/v1/client/sign_in/email_code', 'server' => 'region'],
        'client.sign_in.email_code.verify' => ['method' => 'POST', 'path' => '/v1/client/sign_in/email_code/verify', 'server' => 'region'],
        'client.sign_in.magic_link' => ['method' => 'POST', 'path' => '/v1/client/sign_in/magic_link', 'server' => 'region'],
        'client.sign_in.magic_link.code' => ['method' => 'POST', 'path' => '/v1/client/sign_in/magic_link/code', 'server' => 'region'],
        'client.sign_in.magic_link.verify' => ['method' => 'POST', 'path' => '/v1/client/sign_in/magic_link/verify', 'server' => 'region'],
        'client.sign_in.mfa' => ['method' => 'POST', 'path' => '/v1/client/sign_in/mfa', 'server' => 'region'],
        'client.sign_in.mfa.passkey' => ['method' => 'POST', 'path' => '/v1/client/sign_in/mfa/passkey', 'server' => 'region'],
        'client.sign_in.mfa.passkey.verify' => ['method' => 'POST', 'path' => '/v1/client/sign_in/mfa/passkey/verify', 'server' => 'region'],
        'client.sign_in.mfa.sms' => ['method' => 'POST', 'path' => '/v1/client/sign_in/mfa/sms', 'server' => 'region'],
        'client.sign_in.passkey' => ['method' => 'POST', 'path' => '/v1/client/sign_in/passkey', 'server' => 'region'],
        'client.sign_in.passkey.verify' => ['method' => 'POST', 'path' => '/v1/client/sign_in/passkey/verify', 'server' => 'region'],
        'client.sign_in.sms' => ['method' => 'POST', 'path' => '/v1/client/sign_in/sms', 'server' => 'region'],
        'client.sign_in.sms.verify' => ['method' => 'POST', 'path' => '/v1/client/sign_in/sms/verify', 'server' => 'region'],
        'client.sign_out' => ['method' => 'POST', 'path' => '/v1/client/sign_out', 'server' => 'region'],
        'client.sign_up' => ['method' => 'POST', 'path' => '/v1/client/sign_up', 'server' => 'region'],
        'client.sign_up.code' => ['method' => 'POST', 'path' => '/v1/client/sign_up/code', 'server' => 'region'],
        'client.sign_up.complete' => ['method' => 'POST', 'path' => '/v1/client/sign_up/complete', 'server' => 'region'],
        'client.sign_up.start' => ['method' => 'POST', 'path' => '/v1/client/sign_up/start', 'server' => 'region'],
        'client.sign_up.verify' => ['method' => 'POST', 'path' => '/v1/client/sign_up/verify', 'server' => 'region'],
        'client.step_up' => ['method' => 'POST', 'path' => '/v1/client/step_up', 'server' => 'region'],
        'client.token.refresh' => ['method' => 'POST', 'path' => '/v1/client/token', 'server' => 'region'],
        'discovery.get' => ['method' => 'GET', 'path' => '/.well-known/foxlogin-configuration', 'server' => 'management'],
        'hosted.reset_password' => ['method' => 'GET', 'path' => '/hosted/reset-password', 'server' => 'hosted'],
        'hosted.sign_in' => ['method' => 'GET', 'path' => '/hosted/sign-in', 'server' => 'hosted'],
        'hosted.sign_out' => ['method' => 'GET', 'path' => '/hosted/sign-out', 'server' => 'hosted'],
        'hosted.sign_up' => ['method' => 'GET', 'path' => '/hosted/sign-up', 'server' => 'hosted'],
        'invitations.create' => ['method' => 'POST', 'path' => '/v1/applications/{app_id}/invitations', 'server' => 'management'],
        'invitations.create_bulk' => ['method' => 'POST', 'path' => '/v1/applications/{app_id}/invitations/bulk', 'server' => 'management'],
        'invitations.get' => ['method' => 'GET', 'path' => '/v1/applications/{app_id}/invitations/{invitation_id}', 'server' => 'management'],
        'invitations.list' => ['method' => 'GET', 'path' => '/v1/applications/{app_id}/invitations', 'server' => 'management'],
        'invitations.resend' => ['method' => 'POST', 'path' => '/v1/applications/{app_id}/invitations/{invitation_id}/resend', 'server' => 'management'],
        'invitations.revoke' => ['method' => 'POST', 'path' => '/v1/applications/{app_id}/invitations/{invitation_id}/revoke', 'server' => 'management'],
        'keys.jwks' => ['method' => 'GET', 'path' => '/.well-known/jwks.json', 'server' => 'management'],
        'oauth.google.start' => ['method' => 'GET', 'path' => '/v1/oauth/google/start', 'server' => 'hosted'],
        'oauth.start' => ['method' => 'GET', 'path' => '/v1/oauth/{provider}/start', 'server' => 'hosted'],
        'organization.claim_link' => ['method' => 'POST', 'path' => '/v1/claim-link', 'server' => 'management'],
        'users.batch' => ['method' => 'POST', 'path' => '/v1/applications/{app_id}/users/batch', 'server' => 'management'],
        'users.create' => ['method' => 'POST', 'path' => '/v1/applications/{app_id}/users', 'server' => 'management'],
        'users.get' => ['method' => 'GET', 'path' => '/v1/applications/{app_id}/users/{user_id}', 'server' => 'management'],
        'users.passkeys.delete' => ['method' => 'DELETE', 'path' => '/v1/applications/{app_id}/users/{user_id}/passkeys/{passkey_id}', 'server' => 'management'],
        'users.passkeys.list' => ['method' => 'GET', 'path' => '/v1/applications/{app_id}/users/{user_id}/passkeys', 'server' => 'management'],
    ];

    public readonly string $url;
    private string $storeKey;
    /** @var array{doc: array<string, mixed>, etag: ?string, fetched_at: int, max_age: int}|null */
    private ?array $copy = null;
    private ?int $failedAt = null;
    private bool $restored = false;
    /** @var \Closure(): int */
    private \Closure $now;

    /** @var \WeakMap<ClientInterface, array<string, self>>|null */
    private static ?\WeakMap $shared = null;

    public function __construct(
        string $base,
        private readonly HostPolicy $policy,
        private readonly ClientInterface $http,
        private readonly ?SessionStorage $store = null,
    ) {
        $this->url = self::urlOf($base);
        $this->storeKey = 'foxlogin:discovery:' . $this->url;
        $this->now = static fn (): int => time();
    }

    /**
     * One discovery client per HTTP client, address and host policy (memory only), so every
     * `verifyToken` and admin client in a process shares the copy.
     */
    public static function shared(string $base, HostPolicy $policy, ClientInterface $http): self
    {
        self::$shared ??= new \WeakMap();
        $key = self::urlOf($base) . '|' . $policy->key();
        $byKey = self::$shared[$http] ?? [];
        if (!isset($byKey[$key])) {
            $byKey[$key] = new self($base, $policy, $http);
            self::$shared[$http] = $byKey;
        }
        return $byKey[$key];
    }

    /**
     * `FOXLOGIN_BASE_URL` from the environment (`getenv()`, else `$_ENV`), trimmed and without
     * trailing slashes; null when unset or empty. It names the deployment's root, where the
     * discovery document is served (`https://api-staging.foxlogin.app`). Explicit `baseUrl` /
     * `discoveryUrl` options win over it; it wins over the built-in hosts.
     */
    public static function envBaseUrl(): ?string
    {
        $v = getenv(self::BASE_URL_ENV);
        if (!is_string($v)) {
            $v = $_ENV[self::BASE_URL_ENV] ?? null;
        }
        if (!is_string($v)) {
            return null;
        }
        $v = rtrim(trim($v), '/');
        return $v !== '' ? $v : null;
    }

    /** Forgets every shared copy. For tests. */
    public static function clearShared(): void
    {
        self::$shared = null;
    }

    /** Replaces the clock (seconds). For tests. */
    public function setClock(\Closure $now): void
    {
        $this->now = $now;
    }

    public static function urlOf(string $base): string
    {
        $b = rtrim($base, '/');
        return str_ends_with($b, self::PATH) ? $b : $b . self::PATH;
    }

    public static function builtinRegionHost(string $region): string
    {
        return 'https://' . strtolower($region) . '.auth.foxlogin.app';
    }

    /**
     * Today's hosts and paths. Regions are not listed: any region is
     * `https://<code>.auth.foxlogin.app`.
     *
     * @return array<string, mixed>
     */
    public static function builtinDocument(): array
    {
        return [
            'version' => 1,
            'issuer' => TokenVerifier::ISSUER,
            'management_api' => self::DEFAULT_BASE_URL,
            'callback' => 'https://callback.foxlogin.app',
            'default_region' => 'EU',
            'regions' => [],
            'jwks_uris' => [self::DEFAULT_BASE_URL . '/.well-known/jwks.json'],
            'operations' => self::BUILTIN_OPERATIONS,
        ];
    }

    /**
     * The document, normalized, when this SDK can use it: version 1, every host passing the host
     * check, the fields it needs present. A malformed operation entry is skipped (the built-in
     * one, if any, is used for it). Null otherwise.
     *
     * @return array<string, mixed>|null
     */
    public static function check(mixed $raw, HostPolicy $policy): ?array
    {
        if (!is_array($raw) || ($raw['version'] ?? null) !== 1) {
            return null;
        }
        if (!$policy->allows($raw['management_api'] ?? null) || !is_array($raw['regions'] ?? null) || !is_array($raw['operations'] ?? null)) {
            return null;
        }
        $regions = [];
        foreach ($raw['regions'] as $code => $reg) {
            if (!is_array($reg) || !$policy->allows($reg['host'] ?? null)) {
                return null;
            }
            $entry = ['host' => rtrim($reg['host'], '/')];
            if (array_key_exists('jwks_uri', $reg)) {
                if (!$policy->allows($reg['jwks_uri'])) {
                    return null;
                }
                $entry['jwks_uri'] = $reg['jwks_uri'];
            }
            if (is_string($reg['status'] ?? null)) {
                $entry['status'] = $reg['status'];
            }
            $regions[strtoupper((string) $code)] = $entry;
        }
        $jwks = $raw['jwks_uris'] ?? [];
        if (!is_array($jwks) || !array_is_list($jwks)) {
            return null;
        }
        foreach ($jwks as $u) {
            if (!$policy->allows($u)) {
                return null;
            }
        }
        $operations = [];
        foreach ($raw['operations'] as $name => $op) {
            if (!is_array($op) || !is_string($op['method'] ?? null) || !is_string($op['path'] ?? null)
                || !str_starts_with($op['path'], '/') || !is_string($op['server'] ?? null)) {
                continue;
            }
            $entry = ['method' => strtoupper($op['method']), 'path' => $op['path'], 'server' => $op['server']];
            if (is_array($op['also'] ?? null)) {
                $entry['also'] = array_values(array_filter($op['also'], 'is_string'));
            }
            $operations[(string) $name] = $entry;
        }
        $doc = [
            'version' => 1,
            'issuer' => is_string($raw['issuer'] ?? null) && $raw['issuer'] !== '' ? $raw['issuer'] : TokenVerifier::ISSUER,
            'management_api' => rtrim($raw['management_api'], '/'),
            'regions' => $regions,
            'jwks_uris' => $jwks,
            'operations' => $operations,
        ];
        if (is_string($raw['callback'] ?? null)) {
            $doc['callback'] = $raw['callback'];
        }
        if (is_string($raw['default_region'] ?? null)) {
            $doc['default_region'] = strtoupper($raw['default_region']);
        }
        return $doc;
    }

    public static function maxAgeOf(string $cacheControl): int
    {
        return preg_match('/(?:^|,)\s*max-age\s*=\s*"?(\d+)"?/i', $cacheControl, $m) === 1 ? (int) $m[1] : self::DEFAULT_MAX_AGE;
    }

    /**
     * An operation: from the document, else the built-in table.
     *
     * @param array<string, mixed> $doc
     * @return array{method: string, path: string, server: string}
     * @throws FoxLoginError `unknown_operation`
     */
    public static function operation(array $doc, string $name): array
    {
        $op = $doc['operations'][$name] ?? self::BUILTIN_OPERATIONS[$name] ?? null;
        if ($op === null) {
            throw new FoxLoginError(0, 'unknown_operation', "The discovery document has no operation \"{$name}\".");
        }
        return $op;
    }

    /**
     * The path with `{name}` placeholders filled in from `$params` (URL-encoded) and `$query`
     * appended.
     *
     * @param array{path: string} $op
     * @param array<string, scalar|null> $params
     * @param array<string, mixed> $query
     * @throws FoxLoginError `missing_parameter`
     */
    public static function fillPath(array $op, array $params = [], array $query = []): string
    {
        $path = preg_replace_callback('/\{([^}]+)\}/', static function (array $m) use ($params): string {
            $value = $params[$m[1]] ?? null;
            if ($value === null || $value === '') {
                throw new FoxLoginError(0, 'missing_parameter', "The operation needs the path parameter \"{$m[1]}\".", false, null, null, ['field' => $m[1]]);
            }
            return rawurlencode(is_bool($value) ? ($value ? 'true' : 'false') : (string) $value);
        }, $op['path']);
        $query = array_filter($query, static fn ($v) => $v !== null);
        if ($query === []) {
            return (string) $path;
        }
        return $path . '?' . http_build_query($query, '', '&', PHP_QUERY_RFC3986);
    }

    /** @var array<int, array{0: string, 1: string, 2: string}>|null */
    private static ?array $reverse = null;

    /**
     * Where a typed method's call goes: the built-in operation its method and path are, looked
     * up in the document (method, path re-filled with the same, already encoded, values, query
     * kept). A path that is no built-in operation is sent as it is.
     *
     * @param array<string, mixed> $doc
     * @return array{0: string, 1: string}
     */
    public static function resolve(array $doc, string $method, string $path): array
    {
        if (self::$reverse === null) {
            $entries = [];
            foreach (self::BUILTIN_OPERATIONS as $name => $op) {
                $regex = '#^' . preg_replace_callback(
                    '/\\\\\{([^}]+?)\\\\\}/',
                    static fn (array $m): string => '(?P<' . $m[1] . '>[^/]+)',
                    preg_quote($op['path'], '#')
                ) . '$#';
                $entries[] = [$op['method'], $regex, $name, substr_count($op['path'], '{')];
            }
            usort($entries, static fn (array $a, array $b): int => $a[3] <=> $b[3]);
            self::$reverse = array_map(static fn (array $e): array => [$e[0], $e[1], $e[2]], $entries);
        }
        [$bare, $query] = array_pad(explode('?', $path, 2), 2, null);
        foreach (self::$reverse as [$m, $regex, $name]) {
            if ($m !== strtoupper($method) || preg_match($regex, $bare, $values) !== 1) {
                continue;
            }
            $op = self::operation($doc, $name);
            $missing = false;
            $filled = preg_replace_callback('/\{([^}]+)\}/', static function (array $g) use ($values, &$missing): string {
                if (!isset($values[$g[1]])) {
                    $missing = true;
                    return '';
                }
                return $values[$g[1]];
            }, $op['path']);
            if ($missing) {
                // The document's path needs a value the built-in one does not carry.
                return [$method, $path];
            }
            return [$op['method'], $filled . ($query !== null ? '?' . $query : '')];
        }
        return [$method, $path];
    }

    /**
     * A URL made with a built-in path, with the document's method and path.
     *
     * @param array<string, mixed> $doc
     * @return array{0: string, 1: string}
     */
    public static function relocate(array $doc, string $method, string $url): array
    {
        $parts = parse_url($url);
        if (!is_array($parts) || !isset($parts['scheme'], $parts['host'])) {
            return [$method, $url];
        }
        $origin = $parts['scheme'] . '://' . $parts['host'] . (isset($parts['port']) ? ':' . $parts['port'] : '');
        $path = ($parts['path'] ?? '') . (isset($parts['query']) ? '?' . $parts['query'] : '');
        [$m, $p] = self::resolve($doc, $method, $path);
        return [$m, $origin . $p];
    }

    /**
     * The document without reading it: the last good copy, else the built-ins.
     *
     * @return array<string, mixed>
     */
    public function current(): array
    {
        return $this->copy['doc'] ?? self::builtinDocument();
    }

    public function etag(): ?string
    {
        return $this->copy['etag'] ?? null;
    }

    private function mayRetry(): bool
    {
        return $this->failedAt === null || ($this->now)() - $this->failedAt >= self::RETRY_AFTER_FAILURE;
    }

    /**
     * The document to use now: read first when there is no copy, revalidated when the copy is
     * older than its `max-age`. Never throws.
     *
     * @return array<string, mixed>
     */
    public function get(): array
    {
        $this->restore();
        if ($this->copy === null) {
            if ($this->mayRetry()) {
                $this->refresh();
            }
        } elseif (($this->now)() - $this->copy['fetched_at'] >= $this->copy['max_age'] && $this->mayRetry()) {
            $this->refresh();
        }
        return $this->current();
    }

    /** Reads the document again unless the copy is younger than `$seconds`. Never throws. */
    public function refreshIfOlder(int $seconds): void
    {
        if (($this->copy === null || ($this->now)() - $this->copy['fetched_at'] >= $seconds) && $this->mayRetry()) {
            $this->refresh();
        }
    }

    private function restore(): void
    {
        if ($this->restored) {
            return;
        }
        $this->restored = true;
        if ($this->store === null || $this->copy !== null) {
            return;
        }
        try {
            $raw = $this->store->get($this->storeKey);
        } catch (\Throwable) {
            return;
        }
        $kept = is_string($raw) ? json_decode($raw, true) : null;
        if (!is_array($kept) || !isset($kept['fetched_at'], $kept['max_age'])) {
            return;
        }
        $doc = self::check($kept['doc'] ?? null, $this->policy);
        if ($doc !== null) {
            $this->copy = ['doc' => $doc, 'etag' => is_string($kept['etag'] ?? null) ? $kept['etag'] : null, 'fetched_at' => (int) $kept['fetched_at'], 'max_age' => (int) $kept['max_age']];
        }
    }

    /** Reads (or revalidates) the document now. Never throws. */
    public function refresh(): void
    {
        $headers = ['Accept' => 'application/json'];
        if (($this->copy['etag'] ?? null) !== null) {
            $headers['If-None-Match'] = $this->copy['etag'];
        }
        try {
            $response = $this->http->request('GET', $this->url, [
                'headers' => $headers,
                'http_errors' => false,
                'timeout' => self::FETCH_TIMEOUT,
                'connect_timeout' => self::FETCH_TIMEOUT,
            ]);
        } catch (GuzzleException) {
            $this->failedAt = ($this->now)();
            return;
        }
        $status = $response->getStatusCode();
        $maxAge = self::maxAgeOf($response->getHeaderLine('Cache-Control'));
        if ($status === 304 && $this->copy !== null) {
            $this->copy['fetched_at'] = ($this->now)();
            $this->copy['max_age'] = $maxAge;
        } else {
            $doc = $status === 200 ? self::check(json_decode((string) $response->getBody(), true), $this->policy) : null;
            if ($doc === null) {
                $this->failedAt = ($this->now)();
                return;
            }
            $etag = $response->getHeaderLine('ETag');
            $this->copy = ['doc' => $doc, 'etag' => $etag !== '' ? $etag : null, 'fetched_at' => ($this->now)(), 'max_age' => $maxAge];
        }
        $this->failedAt = null;
        if ($this->store !== null) {
            try {
                $this->store->set($this->storeKey, json_encode($this->copy, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES));
            } catch (\Throwable) {
                // A broken store is not a reason to fail.
            }
        }
    }
}
