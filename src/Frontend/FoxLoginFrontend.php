<?php

declare(strict_types=1);

namespace FoxLogin\Frontend;

use FoxLogin\AppConfig;
use FoxLogin\Discovery;
use FoxLogin\FoxLoginError;
use FoxLogin\HostPolicy;
use FoxLogin\Http\JsonClient;
use FoxLogin\MemoryStorage;
use FoxLogin\Session;
use FoxLogin\SessionStorage;
use FoxLogin\TokenPair;
use FoxLogin\User;
use FoxLogin\Validate;
use GuzzleHttp\Client;
use GuzzleHttp\ClientInterface;

/**
 * The frontend core client (publishable key): configuration, sign-up (one call or in steps,
 * with an email, a phone or a username; guests), password and code sign-in, password reset,
 * requirements (`completeRequirements()`), the second sign-in step with a code
 * (`verifyMfa()`), tokens and refresh, profile, own sessions (`request('client.sessions.list')`),
 * sign-out, plus locate / availability / IP checks and discovery requests.
 *
 * ```php
 * use FoxLogin\Frontend\FoxLoginFrontend;
 *
 * $fox = new FoxLoginFrontend(['publishableKey' => 'pk_live_eu_...']);
 * $fox->signIn(['email' => $email, 'password' => $password]);
 * $token = $fox->getToken(); // send to your backend as Bearer
 * ```
 *
 * Every other feature is its own class of static functions that take this client first, so
 * Composer's autoloader only loads the ones the application calls:
 * `FoxLogin\Frontend\Social`, `MagicLink`, `Passkeys`, `Mfa`, `Sms`, `Hosted`, `Invitations`,
 * `Identifiers`.
 * `FoxLogin\FoxLogin` is this client with every feature as a method.
 *
 * Users are stored in their country's region; every call goes to the right region host on its
 * own (sign-up to the country's region, sign-in and codes to the address's region, session calls
 * to the user's region).
 */
class FoxLoginFrontend
{
    /** `pk_live_eu_...` -> `eu`. */
    public static function regionFromPublishableKey(string $key): string
    {
        if (preg_match('/^pk_(?:live|test)_([a-z]{2})_/', $key, $m) !== 1) {
            throw new FoxLoginError(
                0,
                'invalid_publishable_key',
                'The publishable key must look like pk_live_<region>_...'
            );
        }
        return $m[1];
    }

    /** The publishable key's region host: `baseUrl` when set, else the built-in one. */
    public readonly string $baseUrl;
    /** The `baseUrl` option, or null. */
    private ?string $explicitBase = null;
    /** @internal Protected so tests and subclasses can inspect it; not part of the public API. */
    protected Discovery $discovery;
    private string $key;
    private SessionStorage $storage;
    private JsonClient $http;
    private string $storageKey;

    /**
     * `host` is a host a region named for this account with `409 wrong_region` (`host_region` is
     * set then). Without `host_region` it is the host the sign-in went to, kept by older versions
     * and not used: calls after sign-in go to the host of the account's region.
     *
     * `session_id` is null in sessions stored before 0.10.0.
     *
     * @var array{host: ?string, host_region: ?string, user: User, refresh_token: string, access_token: string, expires_at: int, session_id: ?string}|null
     */
    private ?array $session = null;

    /** @var array<string, string> Region (upper case) -> host, from the `regionHosts` option. */
    private array $hostOverrides = [];
    /** The region of the publishable key (`EU` for `pk_live_eu_…`), or `''`. */
    private string $entryRegion = '';
    private ?AppConfig $config = null;
    /** @var array<string, string> Email (lower case) -> host of its region (from sign-up or locate). */
    private array $emailHosts = [];
    /** @var array<string, string> MFA token -> host that issued it. */
    private array $mfaHosts = [];

    /**
     * A sign-in that still owes something (`status: requirements`): its restricted token, the
     * host that issued it and what is owed. Never a signed-in session: `getToken()` does not
     * return it. Kept in the session storage next to the session.
     *
     * @var array{token: string, refresh_token: ?string, host: string, user: ?User, expires_at: int, requirements: list<string>, details: array{fields: list<string>, identifiers: list<string>, verify: list<array<string, mixed>>}}|null
     */
    private ?array $pending = null;

    /** Reentrancy guard: PHP has no real concurrency within one process, but calling getToken()
     *  from inside a change listener while a refresh is already running must not start a second
     *  HTTP refresh. */
    private bool $refreshing = false;

    /** @var array<int, callable(array): void> */
    private array $listeners = [];
    private int $nextListenerId = 0;

    /**
     * @param array{
     *   publishableKey: string,
     *   baseUrl?: string,
     *   regionHosts?: array<string, string>,
     *   discoveryUrl?: string,
     *   allowedHosts?: array<int, string>,
     *   storage?: SessionStorage,
     *   httpClient?: ClientInterface
     * } $options `baseUrl` overrides the entry region host and `regionHosts` the host of each
     *   region, e.g. `['EU' => 'http://localhost:8081', 'TR' => 'http://localhost:8082']`
     *   (tests, self-hosting). The discovery document is read from `discoveryUrl`, else
     *   `baseUrl`, else the `FOXLOGIN_BASE_URL` environment variable (the deployment root, e.g.
     *   `https://api-staging.foxlogin.app`; region hosts then come from the document), else the
     *   publishable key's region host; `allowedHosts`
     *   (`['auth.example.com', 'http://localhost:8081']`) lets it name hosts outside
     *   foxlogin.app.
     */
    public function __construct(array $options)
    {
        if (!isset($options['publishableKey']) || !is_string($options['publishableKey'])) {
            throw new \InvalidArgumentException('publishableKey is required.');
        }

        $this->key = $options['publishableKey'];
        if (isset($options['baseUrl']) && $options['baseUrl'] !== '') {
            $this->explicitBase = rtrim($options['baseUrl'], '/');
        }
        $this->baseUrl = $this->explicitBase ?? Discovery::builtinRegionHost(self::regionFromPublishableKey($this->key));
        $this->storage = $options['storage'] ?? new MemoryStorage();
        $guzzle = $options['httpClient'] ?? new Client();
        // FOXLOGIN_BASE_URL names the deployment root, where the document is read; region hosts
        // then come from the document. Explicit options win.
        $explicitDiscovery = isset($options['discoveryUrl']) && $options['discoveryUrl'] !== '' ? $options['discoveryUrl'] : null;
        $env = $this->explicitBase === null && $explicitDiscovery === null ? Discovery::envBaseUrl() : null;
        $this->discovery = new Discovery(
            $explicitDiscovery ?? $env ?? $this->baseUrl,
            new HostPolicy([$options['baseUrl'] ?? null, $options['discoveryUrl'] ?? null, $env], $options['allowedHosts'] ?? []),
            $guzzle,
            $this->storage
        );
        $this->http = new JsonClient(
            $guzzle,
            fn (string $method, string $url): array => Discovery::relocate($this->discovery->get(), $method, $url)
        );
        $this->storageKey = 'foxlogin:' . substr($this->key, 0, 24);
        foreach ($options['regionHosts'] ?? [] as $region => $host) {
            $this->hostOverrides[strtoupper((string) $region)] = rtrim((string) $host, '/');
        }
        if (preg_match('/^pk_(?:live|test)_([a-z]{2})_/', $this->key, $m) === 1) {
            $this->entryRegion = strtoupper($m[1]);
        }

        $this->load();
    }

    private function load(): void
    {
        $this->loadPending();
        $raw = $this->storage->get($this->storageKey);
        if ($raw === null) {
            return;
        }
        $decoded = json_decode($raw, true);
        if (!is_array($decoded) || !isset($decoded['user'], $decoded['refresh_token'], $decoded['access_token'], $decoded['expires_at'])) {
            $this->storage->remove($this->storageKey);
            return;
        }
        $this->session = [
            'host' => isset($decoded['host']) && is_string($decoded['host']) ? $decoded['host'] : null,
            'host_region' => isset($decoded['host_region']) && is_string($decoded['host_region']) && $decoded['host_region'] !== ''
                ? $decoded['host_region'] : null,
            'user' => User::fromArray($decoded['user']),
            'refresh_token' => (string) $decoded['refresh_token'],
            'access_token' => (string) $decoded['access_token'],
            'expires_at' => (int) $decoded['expires_at'],
            'session_id' => isset($decoded['session_id']) && is_string($decoded['session_id']) ? $decoded['session_id'] : null,
        ];
    }

    private function loadPending(): void
    {
        $raw = $this->storage->get($this->storageKey . ':requirements');
        $decoded = $raw !== null ? json_decode($raw, true) : null;
        if (!is_array($decoded) || !is_string($decoded['token'] ?? null) || !is_string($decoded['host'] ?? null)) {
            return;
        }
        $this->pending = [
            'token' => $decoded['token'],
            'refresh_token' => is_string($decoded['refresh_token'] ?? null) ? $decoded['refresh_token'] : null,
            'host' => $decoded['host'],
            'user' => is_array($decoded['user'] ?? null) && isset($decoded['user']['id']) ? User::fromArray($decoded['user']) : null,
            'expires_at' => (int) ($decoded['expires_at'] ?? 0),
            'requirements' => self::strings($decoded['requirements'] ?? null),
            'details' => self::requirementDetails($decoded['details'] ?? null),
        ];
    }

    private function persistPending(): void
    {
        $p = $this->pending;
        if ($p === null) {
            $this->storage->remove($this->storageKey . ':requirements');
            return;
        }
        $this->storage->set($this->storageKey . ':requirements', json_encode([
            'token' => $p['token'],
            'refresh_token' => $p['refresh_token'],
            'host' => $p['host'],
            'user' => $p['user']?->toArray(),
            'expires_at' => $p['expires_at'],
            'requirements' => $p['requirements'],
            'details' => $p['details'],
        ], JSON_THROW_ON_ERROR));
    }

    /**
     * @return list<string>
     */
    private static function strings(mixed $value): array
    {
        return is_array($value) ? array_values(array_map('strval', array_filter($value, 'is_string'))) : [];
    }

    /**
     * @return array{fields: list<string>, identifiers: list<string>, verify: list<array<string, mixed>>}
     */
    private static function requirementDetails(mixed $details): array
    {
        $d = is_array($details) ? $details : [];
        return [
            'fields' => self::strings($d['fields'] ?? null),
            'identifiers' => self::strings($d['identifiers'] ?? null),
            'verify' => is_array($d['verify'] ?? null) ? array_values(array_filter($d['verify'], 'is_array')) : [],
        ];
    }

    /**
     * @internal Used by the feature units; not part of the public API.
     *
     * @param array<string, mixed> $body
     * @return array<string, mixed>|null
     */
    public function post(string $path, array $body, ?string $host = null): ?array
    {
        return $this->http->request(
            'POST',
            ($host ?? $this->entryHost()) . $path,
            ['X-Fox-Publishable-Key' => $this->key],
            $body
        );
    }

    /**
     * @internal Used by the feature units; not part of the public API.
     *
     * Host of a region: an override (`regionHosts`; `baseUrl` for the publishable key's region),
     * the discovery document, the application's map, or `https://<region>.auth.foxlogin.app`.
     */
    public function hostOf(string $region): string
    {
        $r = strtoupper($region);
        if (isset($this->hostOverrides[$r])) {
            return $this->hostOverrides[$r];
        }
        if ($r === $this->entryRegion && $this->explicitBase !== null) {
            return $this->explicitBase;
        }
        $host = $this->discovery->get()['regions'][$r]['host'] ?? null;
        if (is_string($host) && $host !== '') {
            return $host;
        }
        if ($r === $this->entryRegion) {
            // The application's map is read from this host: it cannot name it.
            return Discovery::builtinRegionHost($r);
        }
        $config = $this->appConfigOrNull();
        $host = $config?->regions['hosts'][$r] ?? null;
        return is_string($host) && $host !== '' ? rtrim($host, '/') : Discovery::builtinRegionHost($r);
    }

    /**
     * @internal Used by the feature units; not part of the public API.
     *
     * The publishable key's region host (or `baseUrl`).
     */
    public function entryHost(): string
    {
        return $this->entryRegion !== '' ? $this->hostOf($this->entryRegion) : $this->baseUrl;
    }

    /**
     * The discovery document in use: which regions exist, their hosts and every operation's
     * method, path and kind of server. Read on first use and kept for its `max-age`; the
     * built-in hosts and paths when Fox Login could not be reached.
     *
     * @return array<string, mixed>
     */
    public function getDiscovery(): array
    {
        return $this->discovery->get();
    }

    /**
     * Sends any end-user operation of the discovery document by its name (`operationId` in the
     * API reference), also one newer than this package. `{name}` placeholders of its path come
     * from `params` (URL-encoded). It goes to `region`'s host, else the signed-in account's
     * region (with the access token as Bearer, following one `409 wrong_region`), else the
     * publishable key's. A Management API operation throws `wrong_server`.
     *
     * ```php
     * $sessions = $fox->request('client.sessions.list');
     * ```
     *
     * @param array{params?: array<string, scalar|null>, query?: array<string, mixed>, body?: array<string, mixed>|null, region?: string} $options
     * @return array<string, mixed>|null
     */
    public function request(string $operation, array $options = []): ?array
    {
        $op = Discovery::operation($this->discovery->get(), $operation);
        if ($op['server'] !== 'region') {
            throw new FoxLoginError(0, 'wrong_server', "\"{$operation}\" is not an end-user API operation (server \"{$op['server']}\").", false, null, null, ['server' => $op['server']]);
        }
        $path = Discovery::fillPath($op, $options['params'] ?? [], $options['query'] ?? []);
        $body = $options['body'] ?? null;
        $headers = ['X-Fox-Publishable-Key' => $this->key];
        $region = $options['region'] ?? null;
        if (is_string($region) && $region !== '') {
            return $this->http->request($op['method'], $this->hostOf($region) . $path, $headers, $body, false);
        }
        $token = $this->getToken();
        if ($token === null) {
            return $this->http->request($op['method'], $this->entryHost() . $path, $headers, $body, false);
        }
        return $this->atAccountHost($op['method'], $path, $body, $token, false);
    }

    /**
     * The URL of an operation the browser opens (`hosted` operations such as `hosted.sign_in`
     * or `oauth.start`): at `region`'s host, else the signed-in account's, else the
     * publishable key's.
     *
     * @param array{params?: array<string, scalar|null>, query?: array<string, mixed>, region?: string} $options
     */
    public function operationUrl(string $operation, array $options = []): string
    {
        $op = Discovery::operation($this->discovery->get(), $operation);
        $path = Discovery::fillPath($op, $options['params'] ?? [], $options['query'] ?? []);
        $region = $options['region'] ?? null;
        $host = is_string($region) && $region !== '' ? $this->hostOf($region) : $this->sessionHost();
        return $host . $path;
    }

    /**
     * @internal Used by the feature units; not part of the public API.
     *
     * A URL a builder made with a built-in path, with the document's path.
     */
    public function pageUrl(string $url): string
    {
        return Discovery::relocate($this->discovery->get(), 'GET', $url)[1];
    }

    private function appConfigOrNull(): ?AppConfig
    {
        try {
            return $this->getAppConfig();
        } catch (FoxLoginError $e) {
            return null;
        }
    }

    /**
     * Which region a country's users are stored in, from the application's map (Türkiye -> `TR`,
     * every other country -> `EU` when the map can't be read).
     *
     * ```php
     * $fox->regionForCountry('tr'); // 'TR'
     * $fox->regionForCountry('DE'); // 'EU'
     * ```
     */
    public function regionForCountry(string $country): string
    {
        $c = strtoupper(trim($country));
        $regions = $this->appConfigOrNull()?->regions;
        if ($regions !== null) {
            $region = $regions['countries'][$c] ?? $regions['default'] ?? null;
            if (is_string($region) && $region !== '') {
                return strtoupper($region);
            }
        }
        return $c === 'TR' ? 'TR' : 'EU';
    }

    /**
     * @internal Used by the feature units; not part of the public API.
     *
     * The region host where this address signs in (asks Fox Login once per address and caches
     * it). Fox Login answers without telling whether the address has an account.
     */
    public function hostForEmail(string $email): string
    {
        return $this->locateHost(['email' => $email], strtolower(trim($email)));
    }

    /**
     * @internal Used by the feature units; not part of the public API.
     *
     * The region host of the user with this phone number (SMS sign-in); cached like emails.
     */
    public function hostForPhone(string $phone): string
    {
        return $this->locateHost(['phone' => $phone], 'phone:' . (Validate::normalizePhone($phone) ?? trim($phone)));
    }

    /**
     * The region host of the account with this sign-in identifier: what the user typed in the
     * sign-in box (an email, a phone number or a username; Fox Login decides which, with the
     * application's default calling code). Cached like emails. An address with `@` is located
     * as an email; otherwise the server is sent `identifier`. A server older than flexible
     * identifiers (its `getAppConfig()` has no `identifiers`) is asked by `phone` for an
     * international number, by `username` where username sign-in is on, and not at all
     * otherwise (the entry host).
     */
    public function hostForIdentifier(string $identifier): string
    {
        $typed = trim($identifier);
        if (str_contains($typed, '@')) {
            return $this->hostForEmail($typed);
        }
        $config = $this->appConfigOrNull();
        if ($config?->identifiers !== null) {
            return $this->locateHost(['identifier' => $typed], 'identifier:' . strtolower($typed));
        }
        if (Validate::normalizePhone($typed) !== null) {
            return $this->hostForPhone($typed);
        }
        if ($config?->usernameSignIn() === true) {
            return $this->locateHost(['username' => $typed], 'username:' . strtolower($typed));
        }
        return $this->entryHost();
    }

    /**
     * @param array{email?: string, phone?: string, username?: string, identifier?: string} $body
     */
    private function locateHost(array $body, string $cacheKey): string
    {
        if (isset($this->emailHosts[$cacheKey])) {
            return $this->emailHosts[$cacheKey];
        }
        try {
            $r = $this->post('/v1/client/locate', $body) ?? [];
        } catch (FoxLoginError $e) {
            if (in_array($e->getErrorCode(), ['rate_limited', 'invalid_publishable_key'], true)) {
                throw $e;
            }
            return $this->entryHost(); // older servers: single region
        }
        $region = is_string($r['region'] ?? null) ? strtoupper($r['region']) : '';
        $host = $this->hostOverrides[$region] ?? (is_string($r['host'] ?? null) ? rtrim($r['host'], '/') : '');
        if ($host === '') {
            return $this->entryHost();
        }
        $this->emailHosts[$cacheKey] = $host;
        return $host;
    }

    /**
     * The region an account lives in, by its email, phone number, username or (since flexible
     * identifiers) `identifier`, what the user typed in the sign-in box: one of them. Fox Login
     * answers without telling whether the account exists. `signIn()` does this for you.
     *
     * ```php
     * $fox->locate(['username' => 'ece']); // ['region' => 'TR', 'host' => 'https://tr.auth.foxlogin.app']
     * $fox->locate(['identifier' => '0532 123 45 67']);
     * ```
     *
     * @param array{email: string}|array{phone: string}|array{username: string}|array{identifier: string} $input
     * @return array{region: string, host: string}
     */
    public function locate(array $input): array
    {
        $body = array_intersect_key($input, ['email' => true, 'phone' => true, 'username' => true, 'identifier' => true]);
        $r = $this->post('/v1/client/locate', $body) ?? [];
        $region = is_string($r['region'] ?? null) ? strtoupper($r['region']) : '';
        $host = $this->hostOverrides[$region] ?? (is_string($r['host'] ?? null) ? rtrim($r['host'], '/') : '');
        return ['region' => $region, 'host' => $host];
    }

    /**
     * @internal Used by the feature units; not part of the public API.
     *
     * Host of the region the signed-in account lives in: every call after sign-in (refresh,
     * sign-out, profile, password, sessions, MFA, step-up, passkeys, SMS) goes there, whichever
     * host the sign-in went to. A host learned from `409 wrong_region` wins. The entry host when
     * signed out.
     */
    public function sessionHost(): string
    {
        $session = $this->session;
        if ($session === null) {
            return $this->entryHost();
        }
        if ($session['host'] !== null && $session['host_region'] !== null) {
            return $session['host'];
        }
        $region = $this->accountRegion($session['user'], $session['access_token']);
        if ($region === null) {
            return $session['host'] ?? $this->entryHost();
        }
        return $this->hostOf($region);
    }

    /**
     * The host of the region the signed-in user's account lives in (the entry host when signed
     * out). For your own calls to the end-user API with `getToken()`.
     */
    public function accountHost(): string
    {
        return $this->sessionHost();
    }

    /**
     * The region the signed-in account lives in: the user's `region`, else the `rgn` claim of the
     * access token, else the region in the user id (`usr_tr_…`). Null when none names one.
     */
    private function accountRegion(User $user, string $accessToken): ?string
    {
        if (trim($user->region) !== '') {
            return strtoupper($user->region);
        }
        $parts = explode('.', $accessToken);
        if (count($parts) >= 2) {
            $json = base64_decode(strtr($parts[1], '-_', '+/'), true);
            $claims = is_string($json) ? json_decode($json, true) : null;
            $rgn = is_array($claims) ? ($claims['rgn'] ?? null) : null;
            if (is_string($rgn) && trim($rgn) !== '') {
                return strtoupper($rgn);
            }
        }
        return preg_match('/^usr_([a-z]{2})_/', $user->id, $m) === 1 ? strtoupper($m[1]) : null;
    }

    /**
     * @internal Used by the feature units; not part of the public API.
     *
     * A call after sign-in at the account's host (`$token` null sends no Authorization); follows
     * one `409 wrong_region` and remembers the host it names.
     *
     * @param array<string, mixed>|null $body
     * @return array<string, mixed>|null
     */
    public function atAccountHost(string $method, string $path, ?array $body, ?string $token, bool $typed = true): ?array
    {
        $headers = ['X-Fox-Publishable-Key' => $this->key];
        if ($token !== null) {
            $headers['Authorization'] = 'Bearer ' . $token;
        }
        try {
            return $this->http->request($method, $this->sessionHost() . $path, $headers, $body, $typed);
        } catch (FoxLoginError $e) {
            $next = $this->wrongRegionHost($e);
            if ($next === null) {
                throw $e;
            }
            if ($this->session !== null) {
                $region = strtoupper((string) ($e->getDetails()['region'] ?? ''));
                $this->session['host'] = $next;
                $this->session['host_region'] = $region !== '' ? $region : '?';
                $this->persist();
            }
            return $this->http->request($method, $next . $path, $headers, $body, $typed);
        }
    }

    private function save(User $user, TokenPair $tokens, ?string $host = null): void
    {
        $this->session = [
            'host' => $host ?? ($this->session['host'] ?? null),
            // A new sign-in (host given) drops a host learned from wrong_region.
            'host_region' => $host === null ? ($this->session['host_region'] ?? null) : null,
            'user' => $user,
            'refresh_token' => $tokens->refreshToken,
            'access_token' => $tokens->accessToken,
            'expires_at' => (int) (microtime(true) * 1000) + $tokens->expiresIn * 1000,
            'session_id' => $tokens->sessionId !== '' ? $tokens->sessionId : ($this->session['session_id'] ?? null),
        ];
        $this->persist();
        $this->emit();
    }

    private function persist(): void
    {
        $session = $this->session;
        if ($session === null) {
            return;
        }
        $this->storage->set($this->storageKey, json_encode([
            'host' => $session['host'],
            'host_region' => $session['host_region'],
            'user' => $session['user']->toArray(),
            'refresh_token' => $session['refresh_token'],
            'access_token' => $session['access_token'],
            'expires_at' => $session['expires_at'],
            'session_id' => $session['session_id'],
        ], JSON_THROW_ON_ERROR));
    }

    private function clear(): void
    {
        $had = $this->session !== null;
        $this->session = null;
        $this->storage->remove($this->storageKey);
        if ($had) {
            $this->emit();
        }
    }

    private function emit(): void
    {
        $state = $this->state();
        foreach ($this->listeners as $listener) {
            $listener($state);
        }
    }

    /**
     * @return array{status: 'signed_in', user: User}|array{status: 'signed_out'}
     */
    public function state(): array
    {
        return $this->session !== null
            ? ['status' => 'signed_in', 'user' => $this->session['user']]
            : ['status' => 'signed_out'];
    }

    public function user(): ?User
    {
        return $this->session['user'] ?? null;
    }

    /**
     * Called on sign-in, refresh, profile changes and sign-out. Returns an unsubscribe closure.
     *
     * @param callable(array): void $listener
     */
    public function onChange(callable $listener): \Closure
    {
        $id = $this->nextListenerId++;
        $this->listeners[$id] = $listener;
        return function () use ($id): void {
            unset($this->listeners[$id]);
        };
    }

    /**
     * The application's public configuration: name, region, which sign-in methods are on, the
     * providers, the user fields the sign-up form should show (off / optional / required) and
     * the regions. Fetched once per instance; a failed fetch is not cached.
     */
    public function getAppConfig(): AppConfig
    {
        if ($this->config === null) {
            $data = $this->http->request(
                'GET',
                $this->entryHost() . '/v1/client/app',
                ['X-Fox-Publishable-Key' => $this->key]
            ) ?? [];
            $this->config = AppConfig::fromArray($data);
        }
        return $this->config;
    }

    /**
     * The visitor's IP country and whether the application lets them sign up / sign in from
     * there (dashboard: Login settings › General › only listed countries + IP check). Use it to
     * explain before the form; the server enforces it anyway (`ip_country_not_allowed`, 403).
     * `country` is null when unknown. On a server, the IP is the one your backend calls from.
     *
     * ```php
     * $fox->checkIp(); // ['country' => 'US', 'signUpAllowed' => false, 'signInAllowed' => true, 'ipCheck' => true]
     * ```
     *
     * @return array{country: ?string, signUpAllowed: bool, signInAllowed: bool, ipCheck: bool}
     */
    public function checkIp(): array
    {
        $r = $this->http->request(
            'GET',
            $this->entryHost() . '/v1/client/ip',
            ['X-Fox-Publishable-Key' => $this->key]
        ) ?? [];
        return [
            'country' => is_string($r['country'] ?? null) ? $r['country'] : null,
            'signUpAllowed' => (bool) ($r['sign_up_allowed'] ?? false),
            'signInAllowed' => (bool) ($r['sign_in_allowed'] ?? false),
            'ipCheck' => (bool) ($r['ip_check'] ?? false),
        ];
    }

    /**
     * Is this username or phone number valid and still free in the application (all regions)?
     * Use it while the user types in a sign-up or profile form. Email addresses can't be checked
     * (that would reveal which addresses have accounts). `value` comes back normalised.
     *
     * ```php
     * $fox->checkAvailability(['field' => 'username', 'value' => 'ece']);
     * // ['field' => 'username', 'value' => 'ece', 'available' => true]
     * ```
     *
     * @param array{field: 'username'|'phone', value: string} $input
     * @return array{field: string, value: string, available: bool}
     */
    public function checkAvailability(array $input): array
    {
        /** @var array{field: string, value: string, available: bool} $result */
        $result = $this->post('/v1/client/check', ['field' => $input['field'], 'value' => $input['value']]) ?? [];
        return $result;
    }

    /**
     * The identifiers of a sign-up-shaped input, checked before anything is sent: `email`,
     * `phone` (normalised to E.164) and `username`, whichever are given. Malformed values throw
     * `invalid_email`, `invalid_phone` or `invalid_username` (status 0, `getDetails()['field']`).
     *
     * @param array<string, mixed> $input
     * @return array{email?: string, phone?: string, username?: string}
     */
    private static function identifierFields(array $input): array
    {
        $out = [];
        $email = $input['email'] ?? null;
        if (is_string($email) && trim($email) !== '') {
            if (!Validate::isValidEmail($email)) {
                throw new FoxLoginError(0, FoxLoginError::INVALID_EMAIL, 'Enter a valid email address.', false, null, null, ['field' => 'email']);
            }
            $out['email'] = trim($email);
        }
        $phone = $input['phone'] ?? null;
        if (is_string($phone) && trim($phone) !== '') {
            $out['phone'] = Validate::normalizePhone($phone) ?? throw new FoxLoginError(
                0,
                FoxLoginError::INVALID_PHONE,
                'Enter the phone number with its country code, such as +905321234567.',
                false,
                null,
                null,
                ['field' => 'phone']
            );
        }
        $username = $input['username'] ?? null;
        if (is_string($username) && trim($username) !== '') {
            if (!Validate::isValidUsername($username)) {
                throw new FoxLoginError(0, FoxLoginError::INVALID_USERNAME, 'A username is 3 to 32 characters: letters, digits, _ . and -.', false, null, null, ['field' => 'username']);
            }
            $out['username'] = trim($username);
        }
        return $out;
    }

    /**
     * The value a verify / steps call names: `email`, `phone` or `identifier` (what the user
     * typed), with the host of its region.
     *
     * @param array<string, mixed> $input
     * @return array{0: array{email?: string, phone?: string, identifier?: string}, 1: string}
     */
    private function namedValue(array $input): array
    {
        if (is_string($input['email'] ?? null) && trim($input['email']) !== '') {
            return [['email' => $input['email']], $this->hostForEmail($input['email'])];
        }
        if (is_string($input['phone'] ?? null) && trim($input['phone']) !== '') {
            $phone = Validate::normalizePhone($input['phone']) ?? trim($input['phone']);
            return [['phone' => $phone], $this->hostForPhone($phone)];
        }
        if (is_string($input['identifier'] ?? null) && trim($input['identifier']) !== '') {
            return [['identifier' => trim($input['identifier'])], $this->hostForIdentifier($input['identifier'])];
        }
        throw self::missingIdentifier();
    }

    private static function missingIdentifier(): FoxLoginError
    {
        return new FoxLoginError(0, FoxLoginError::MISSING_IDENTIFIER, 'Give an email address, a phone number or a username.', false, null, null, ['field' => 'identifier']);
    }

    /** Users do not choose labels: a sign-up with labels is refused before anything is sent. */
    private static function refuseLabels(mixed $labels): void
    {
        if ($labels !== null && $labels !== []) {
            throw new FoxLoginError(
                0,
                FoxLoginError::LABELS_NOT_ALLOWED,
                'Users do not choose labels. Set them from your backend with FoxLoginServer::setLabels().',
                false,
                null,
                null,
                ['field' => 'labels']
            );
        }
    }

    /**
     * Remembers the host a sign-up went to for each value it gave, so the verify call goes there.
     *
     * @param array{email?: string, phone?: string, username?: string, identifier?: string} $values
     */
    private function rememberHost(array $values, string $host): void
    {
        if (isset($values['email'])) {
            $this->emailHosts[strtolower(trim($values['email']))] = $host;
        }
        if (isset($values['phone'])) {
            $this->emailHosts['phone:' . $values['phone']] = $host;
        }
        if (isset($values['identifier'])) {
            $typed = trim($values['identifier']);
            if (str_contains($typed, '@')) {
                $this->emailHosts[strtolower($typed)] = $host;
            } else {
                $this->emailHosts['identifier:' . strtolower($typed)] = $host;
            }
        }
    }

    /**
     * Posts a sign-up step to the region of `country`, following one `409 wrong_region`.
     *
     * @param array<string, mixed> $body
     * @return array{0: array<string, mixed>|null, 1: string}
     */
    private function postToCountry(string $path, array $body, string $country): array
    {
        $host = $this->hostOf($this->regionForCountry($country));
        try {
            $result = $this->post($path, $body, $host);
        } catch (FoxLoginError $e) {
            $host = $this->wrongRegionHost($e) ?? throw $e;
            $result = $this->post($path, $body, $host);
        }
        return [$result, $host];
    }

    /** Whether an answer is a sign-in result (a session, a second step or requirements). */
    private static function isOutcome(?array $data): bool
    {
        return is_array($data)
            && (isset($data['user']) || isset($data['mfa_token']) || isset($data['requirements_token'])
                || in_array($data['status'] ?? null, ['requirements', 'mfa_required', 'mfa_setup_required'], true));
    }

    /**
     * One-call sign-up with the application's identifiers (`getAppConfig()->identifiers`):
     * `email`, `phone` (international format) and/or `username`, at least one (`password` where
     * the application signs in with passwords). `profile` holds the values of the application's
     * user fields; the sign-up goes to the region of `country`.
     *
     * With an email or a phone a code goes to it (to the email when both are given): resolves
     * to `['status' => 'verification_sent', 'channel' => 'email'|'phone']` (`channel` when the
     * server sends it), also when the value already has an account; then `verifySignUp()`. With
     * a username only the account is made at once: the sign-in result, like `signIn()`.
     *
     * Rejected before anything is sent, with status 0 and `getDetails()['field']`: no identifier
     * (`missing_identifier`), a malformed email (`invalid_email`), phone (`invalid_phone`),
     * username (`invalid_username`) or profile phone (`invalid_field`), and any `labels`
     * (`labels_not_allowed`: users do not choose labels; set them from your backend).
     *
     * @param array{email?: string, phone?: string, username?: string, password?: string, country: string, name?: string, profile?: array<string, mixed>} $input
     * @return array{status: 'verification_sent', channel?: string}|array{status: 'signed_in', user: User}|array{status: 'mfa_required'|'mfa_setup_required', mfaToken: string, factors?: list<string>}|array{status: 'requirements', requirements: list<string>, details: array{fields: list<string>, identifiers: list<string>, verify: list<array<string, mixed>>}, requirementsToken: string, expiresIn: int, user: ?User}
     */
    public function signUp(array $input): array
    {
        self::refuseLabels($input['labels'] ?? null);
        $body = self::identifierFields($input);
        if ($body === []) {
            throw self::missingIdentifier();
        }
        Support::checkProfilePhone(is_array($input['profile'] ?? null) ? $input['profile'] : null);
        foreach (['password', 'name', 'profile'] as $key) {
            if (isset($input[$key])) {
                $body[$key] = $input[$key];
            }
        }
        $body['country'] = (string) $input['country'];

        // The user is stored in their country's region: send the sign-up to that region's host.
        [$result, $host] = $this->postToCountry('/v1/client/sign_up', $body, (string) $input['country']);
        $this->rememberHost($body, $host);
        if (self::isOutcome($result)) {
            /** @var array<string, mixed> $result */
            return $this->outcome($result, $host);
        }
        return self::sent($result);
    }

    /**
     * @param array<string, mixed>|null $result
     * @return array{status: string, channel?: string}
     */
    private static function sent(?array $result): array
    {
        $out = Support::status($result, 'verification_sent');
        if (is_string($result['channel'] ?? null)) {
            $out['channel'] = $result['channel'];
        }
        return $out;
    }

    /**
     * A guest account: nothing but a country (plus optional `name` and `profile`); the user
     * gets a random username `guest-xxxxx` and is signed in. They can add an email or a phone
     * later (`Identifiers::startIdentifierChange()`). Needs guests turned on for the application
     * (`getAppConfig()->guestEnabled()`), else `403 guest_disabled`.
     *
     * @param array{country: string, name?: string, profile?: array<string, mixed>} $input
     * @return array{status: 'signed_in', user: User}|array{status: 'mfa_required'|'mfa_setup_required', mfaToken: string, factors?: list<string>}|array{status: 'requirements', requirements: list<string>, details: array{fields: list<string>, identifiers: list<string>, verify: list<array<string, mixed>>}, requirementsToken: string, expiresIn: int, user: ?User}
     */
    public function signUpAsGuest(array $input): array
    {
        self::refuseLabels($input['labels'] ?? null);
        Support::checkProfilePhone(is_array($input['profile'] ?? null) ? $input['profile'] : null);
        $body = ['country' => (string) $input['country']];
        foreach (['name', 'profile'] as $key) {
            if (isset($input[$key])) {
                $body[$key] = $input[$key];
            }
        }
        [$result, $host] = $this->postToCountry('/v1/client/sign_up/guest', $body, (string) $input['country']);
        return $this->outcome($result ?? [], $host);
    }

    /**
     * @internal Used by the feature units; not part of the public API.
     *
     * Posts a sign-in-shaped request and returns its result (see `outcome()`).
     *
     * @param array<string, mixed> $body
     * @return array{status: 'signed_in', user: User}|array{status: 'mfa_required'|'mfa_setup_required', mfaToken: string, factors?: list<string>}|array{status: 'requirements', requirements: list<string>, details: array{fields: list<string>, identifiers: list<string>, verify: list<array<string, mixed>>}, requirementsToken: string, expiresIn: int, user: ?User}
     */
    public function completeSignIn(string $path, array $body, ?string $host = null): array
    {
        $host ??= $this->entryHost();
        return $this->outcome($this->post($path, $body, $host) ?? [], $host);
    }

    /**
     * @internal Used by the feature units; not part of the public API.
     *
     * A sign-in answer as the SDK returns it: the signed-in user (stored), a second-factor step
     * (nothing stored): `mfa_required` (ask for the code, then `verifyMfa()`) or
     * `mfa_setup_required` (the application requires 2FA and the user has none yet: show
     * `Mfa::setupTotp($fox, ['mfaToken' => ...])`, then
     * `Mfa::enableTotp($fox, ['code' => ..., 'mfaToken' => ...])` signs in), or `requirements`:
     * the sign-in still owes something (`data_required`: fill in `details['fields']` /
     * `details['identifiers']`; `verification_required`: verify `details['verify']`;
     * `mfa_setup_required`). A requirements answer is **not** a signed-in session: nothing is
     * stored as one, `getToken()` stays null; its restricted token is kept for `getProfile()`,
     * `updateProfile()`, the identifier calls and `completeRequirements()`.
     *
     * Both second-factor steps carry `factors` when the server sends them: what the user has
     * (`totp`, `sms`, `passkey`), or may set up. Older servers leave it out.
     *
     * @param array<string, mixed> $data
     * @return array{status: 'signed_in', user: User}|array{status: 'mfa_required'|'mfa_setup_required', mfaToken: string, factors?: list<string>}|array{status: 'requirements', requirements: list<string>, details: array{fields: list<string>, identifiers: list<string>, verify: list<array<string, mixed>>}, requirementsToken: string, expiresIn: int, user: ?User}
     */
    public function outcome(array $data, string $host): array
    {
        $status = $data['status'] ?? null;
        if ($status === 'mfa_required' || $status === 'mfa_setup_required') {
            $mfaToken = (string) $data['mfa_token'];
            $this->mfaHosts[$mfaToken] = $host;
            $result = ['status' => $status, 'mfaToken' => $mfaToken];
            if (is_array($data['factors'] ?? null)) {
                $result['factors'] = array_values(array_filter($data['factors'], 'is_string'));
            }
            return $result;
        }
        if (self::isRequirements($data)) {
            return $this->holdRequirements($data, $host);
        }
        $session = Session::fromArray($data);
        // The session belongs to the user's region (a Google sign-up may be created elsewhere).
        $sessionHost = $session->user->region !== '' ? $this->hostOf($session->user->region) : $host;
        $this->dropPending();
        $this->save($session->user, $session->tokens, $sessionHost);
        return ['status' => 'signed_in', 'user' => $session->user];
    }

    /**
     * Whether a sign-in answer is `status: requirements` (a restricted session): never stored
     * as signed in.
     *
     * @param array<string, mixed> $data
     */
    public static function isRequirements(array $data): bool
    {
        return ($data['status'] ?? null) === 'requirements'
            || (is_string($data['requirements_token'] ?? null) && $data['requirements_token'] !== '');
    }

    /**
     * @param array<string, mixed> $data
     * @return array{status: 'requirements', requirements: list<string>, details: array{fields: list<string>, identifiers: list<string>, verify: list<array<string, mixed>>}, requirementsToken: string, expiresIn: int, user: ?User}
     */
    private function holdRequirements(array $data, string $host): array
    {
        $token = is_string($data['requirements_token'] ?? null) && $data['requirements_token'] !== ''
            ? $data['requirements_token']
            : (string) ($data['access_token'] ?? '');
        $expiresIn = (int) ($data['expires_in'] ?? 0);
        $user = is_array($data['user'] ?? null) && isset($data['user']['id']) ? User::fromArray($data['user']) : null;
        $this->pending = [
            'token' => $token,
            'refresh_token' => is_string($data['refresh_token'] ?? null) ? $data['refresh_token'] : null,
            'host' => $user !== null && $user->region !== '' ? $this->hostOf($user->region) : $host,
            'user' => $user,
            'expires_at' => (int) (microtime(true) * 1000) + $expiresIn * 1000,
            'requirements' => self::strings($data['requirements'] ?? null),
            'details' => self::requirementDetails($data['details'] ?? null),
        ];
        $this->persistPending();
        return [
            'status' => 'requirements',
            'requirements' => $this->pending['requirements'],
            'details' => $this->pending['details'],
            'requirementsToken' => $token,
            'expiresIn' => $expiresIn,
            'user' => $user,
        ];
    }

    private function dropPending(): void
    {
        if ($this->pending !== null) {
            $this->pending = null;
            $this->persistPending();
        }
    }

    /**
     * The sign-in that still owes something, as the last `requirements` result returned it
     * (`requirementsToken`, `requirements`, `details`, `user`); null when none is waiting.
     *
     * @return array{status: 'requirements', requirements: list<string>, details: array{fields: list<string>, identifiers: list<string>, verify: list<array<string, mixed>>}, requirementsToken: string, expiresIn: int, user: ?User}|null
     */
    public function pendingRequirements(): ?array
    {
        $p = $this->pending;
        if ($p === null) {
            return null;
        }
        return [
            'status' => 'requirements',
            'requirements' => $p['requirements'],
            'details' => $p['details'],
            'requirementsToken' => $p['token'],
            'expiresIn' => max(0, intdiv($p['expires_at'] - (int) (microtime(true) * 1000), 1000)),
            'user' => $p['user'],
        ];
    }

    /** The restricted token of the sign-in that still owes something, or null. */
    public function requirementsToken(): ?string
    {
        return $this->pending['token'] ?? null;
    }

    /**
     * Once what a `requirements` result asked for is done (profile filled in with
     * `updateProfile()`, an identifier verified with the identifier calls), finishes the
     * sign-in: `POST /v1/client/requirements/complete` with the restricted token. Returns the
     * sign-in result (the session is stored on `signed_in`), or `requirements` again; a server
     * that still sees something owed answers `403 requirements_pending` (`getDetails()` names
     * what). `requirementsToken` overrides the kept token. Throws `signed_out` (401) when no
     * sign-in is waiting.
     *
     * @param array{requirementsToken?: string} $input
     * @return array{status: 'signed_in', user: User}|array{status: 'mfa_required'|'mfa_setup_required', mfaToken: string, factors?: list<string>}|array{status: 'requirements', requirements: list<string>, details: array{fields: list<string>, identifiers: list<string>, verify: list<array<string, mixed>>}, requirementsToken: string, expiresIn: int, user: ?User}
     */
    public function completeRequirements(array $input = []): array
    {
        $token = $input['requirementsToken'] ?? $this->pending['token'] ?? null;
        if (!is_string($token) || $token === '') {
            throw new FoxLoginError(401, 'signed_out', 'No sign-in is waiting for requirements.');
        }
        $host = $this->pending['host'] ?? $this->entryHost();
        $data = $this->http->request(
            'POST',
            $host . '/v1/client/requirements/complete',
            ['X-Fox-Publishable-Key' => $this->key, 'Authorization' => 'Bearer ' . $token],
            []
        ) ?? [];
        return $this->outcome($data, $host);
    }

    /**
     * @internal Used by the feature units; not part of the public API.
     *
     * A call with the signed-in user's access token at their region, or, while a sign-in
     * waits for requirements, with its restricted token at the host that issued it. Throws
     * `signed_out` (401) with neither.
     *
     * @param array<string, mixed>|null $body
     * @return array<string, mixed>|null
     */
    public function bearerCall(string $method, string $path, ?array $body = null): ?array
    {
        $token = $this->getToken();
        if ($token !== null) {
            return $this->atAccountHost($method, $path, $body, $token);
        }
        $pending = $this->pending;
        if ($pending === null) {
            throw new FoxLoginError(401, 'signed_out', 'Sign in first.');
        }
        return $this->http->request(
            $method,
            $pending['host'] . $path,
            ['X-Fox-Publishable-Key' => $this->key, 'Authorization' => 'Bearer ' . $pending['token']],
            $body
        );
    }

    /**
     * @internal Keeps the user a call returned as the signed-in (or waiting) user.
     */
    public function replaceUser(User $user): void
    {
        if ($this->session !== null) {
            $this->session['user'] = $user;
            $this->persist();
            $this->emit();
        } elseif ($this->pending !== null) {
            $this->pending['user'] = $user;
            $this->persistPending();
        }
    }

    /**
     * Stores the restricted sign-in a second-factor answer turned into and throws
     * `403 requirements_pending` (`getDetails()`: `requirements`, `details`,
     * `requirementsToken`): the call that expected a session cannot return one.
     *
     * @param array<string, mixed> $data
     */
    private function requirementsInstead(array $data, string $host): FoxLoginError
    {
        $held = $this->holdRequirements($data, $host);
        return new FoxLoginError(
            403,
            FoxLoginError::REQUIREMENTS_PENDING,
            'The sign-in still has requirements to meet; see pendingRequirements().',
            false,
            null,
            null,
            ['requirements' => $held['requirements'], 'details' => $held['details'], 'requirementsToken' => $held['requirementsToken']]
        );
    }

    /**
     * With an `email` or a `phone`: the code sent to it creates the account (sent by
     * `signUp()`). `identifier` (what the user typed) works too.
     *
     * @param array{email?: string, phone?: string, identifier?: string, code: string} $input
     * @return array{status: 'signed_in', user: User}|array{status: 'mfa_required'|'mfa_setup_required', mfaToken: string, factors?: list<string>}|array{status: 'requirements', requirements: list<string>, details: array{fields: list<string>, identifiers: list<string>, verify: list<array<string, mixed>>}, requirementsToken: string, expiresIn: int, user: ?User}
     */
    public function verifySignUp(array $input): array
    {
        [$named, $host] = $this->namedValue($input);
        return $this->completeSignIn('/v1/client/sign_up/verify', $named + ['code' => $input['code']], $host);
    }

    /**
     * Password sign-in. `identifier` is what the user typed in the sign-in box: an email, a
     * phone number or a username (Fox Login decides which, with the application's default
     * calling code); `email` keeps working. A wrong or unknown identifier answers like a wrong
     * password (`401 invalid_credentials`). A value the account has not verified yet signs in
     * as `requirements` (`verification_required`): a code went to it.
     *
     * ```php
     * $fox->signIn(['identifier' => 'ece', 'password' => '…']);
     * $fox->signIn(['identifier' => '+905321234567', 'password' => '…']);
     * $fox->signIn(['email' => 'ece@example.com', 'password' => '…']);
     * ```
     *
     * @param array{email: string, password: string}|array{identifier: string, password: string} $input
     * @return array{status: 'signed_in', user: User}|array{status: 'mfa_required'|'mfa_setup_required', mfaToken: string, factors?: list<string>}|array{status: 'requirements', requirements: list<string>, details: array{fields: list<string>, identifiers: list<string>, verify: list<array<string, mixed>>}, requirementsToken: string, expiresIn: int, user: ?User}
     */
    public function signIn(array $input): array
    {
        if (!isset($input['identifier'])) {
            return $this->completeSignIn('/v1/client/sign_in', $input, $this->hostForEmail($input['email']));
        }
        $identifier = (string) $input['identifier'];
        return $this->completeSignIn(
            '/v1/client/sign_in',
            ['identifier' => $identifier, 'password' => $input['password']],
            $this->hostForIdentifier($identifier)
        );
    }

    /**
     * Second step when a sign-in-shaped call returned `mfa_required`: a TOTP, recovery or SMS
     * code. `factor` names it (`totp`, `recovery`, or `sms` after `Mfa::sendMfaSmsCode()`); left out,
     * the server decides. Stores the session. When the sign-in still owes something it is kept
     * as `pendingRequirements()` and `403 requirements_pending` is thrown (never a session).
     *
     * @param array{mfaToken: string, code: string, factor?: string} $input
     */
    public function verifyMfa(array $input): User
    {
        // Verified at the region that issued the MFA token.
        $host = $this->mfaHosts[$input['mfaToken']] ?? $this->entryHost();
        $body = ['mfa_token' => $input['mfaToken'], 'code' => $input['code']];
        if (($input['factor'] ?? '') !== '') {
            $body['factor'] = $input['factor'];
        }
        $data = $this->post('/v1/client/sign_in/mfa', $body, $host) ?? [];
        unset($this->mfaHosts[$input['mfaToken']]);
        if (self::isRequirements($data)) {
            throw $this->requirementsInstead($data, $host);
        }
        $this->dropPending();
        $session = Session::fromArray($data);
        $this->save($session->user, $session->tokens, $host);
        return $session->user;
    }

    /**
     * @internal Used by the feature units; not part of the public API.
     *
     * A 2FA call with the access token, or (during a sign-in) with the setup `mfaToken` at the
     * host that issued it.
     *
     * @param array<string, mixed> $body
     * @return array<string, mixed>|null
     */
    public function mfaCall(string $path, array $body, ?string $mfaToken = null): ?array
    {
        if ($mfaToken !== null && $mfaToken !== '') {
            return $this->post($path, array_merge($body, ['mfa_token' => $mfaToken]), $this->mfaHosts[$mfaToken] ?? $this->entryHost());
        }
        $token = $this->getToken();
        if ($token === null) {
            throw new FoxLoginError(401, 'signed_out', 'Sign in first.');
        }
        return $this->atAccountHost('POST', $path, $body, $token);
    }

    /**
     * Sends a sign-in code. With `identifier` (what the user typed: an email gets an email code,
     * a phone number an SMS) it goes to `POST /v1/client/sign_in/code`; with `email` to the
     * email-code endpoint as before. Always resolves to `['status' => 'code_sent']`, also when
     * no account has the value.
     *
     * @param array{email: string}|array{identifier: string} $input
     * @return array{status: string}
     */
    public function sendSignInCode(array $input): array
    {
        if (isset($input['identifier'])) {
            $identifier = trim((string) $input['identifier']);
            $result = $this->post('/v1/client/sign_in/code', ['identifier' => $identifier], $this->hostForIdentifier($identifier));
            return Support::status($result, 'code_sent');
        }
        /** @var array{status: string} $result */
        $result = $this->post('/v1/client/sign_in/email_code', $input, $this->hostForEmail($input['email'])) ?? [];
        return $result;
    }

    /**
     * Signs in with the code `sendSignInCode(['identifier' => …])` sent (email or SMS).
     *
     * @param array{identifier: string, code: string} $input
     * @return array{status: 'signed_in', user: User}|array{status: 'mfa_required'|'mfa_setup_required', mfaToken: string, factors?: list<string>}|array{status: 'requirements', requirements: list<string>, details: array{fields: list<string>, identifiers: list<string>, verify: list<array<string, mixed>>}, requirementsToken: string, expiresIn: int, user: ?User}
     */
    public function verifySignInCode(array $input): array
    {
        $identifier = trim((string) $input['identifier']);
        return $this->completeSignIn(
            '/v1/client/sign_in/code/verify',
            ['identifier' => $identifier, 'code' => $input['code']],
            $this->hostForIdentifier($identifier)
        );
    }

    /**
     * Signs in with the emailed code (passwordless). With `identifier` in place of `email` it is
     * `verifySignInCode()`.
     *
     * @param array{email: string, code: string}|array{identifier: string, code: string} $input
     * @return array{status: 'signed_in', user: User}|array{status: 'mfa_required'|'mfa_setup_required', mfaToken: string, factors?: list<string>}|array{status: 'requirements', requirements: list<string>, details: array{fields: list<string>, identifiers: list<string>, verify: list<array<string, mixed>>}, requirementsToken: string, expiresIn: int, user: ?User}
     */
    public function signInWithCode(array $input): array
    {
        if (isset($input['identifier'])) {
            return $this->verifySignInCode(['identifier' => (string) $input['identifier'], 'code' => $input['code']]);
        }
        return $this->completeSignIn('/v1/client/sign_in/email_code/verify', $input, $this->hostForEmail($input['email']));
    }

    /**
     * Starts a password reset for `email`, or `identifier` (what the user typed: an email, or a
     * phone number, which gets an SMS code). When the application resets by link
     * (`getAppConfig()->passwordReset['method'] === 'link'`), the email links to `redirectUrl`
     * (one of the application's redirect URLs) with a `prt_…` token: read it there and call
     * `confirmPasswordResetLink()`. Resolves to `code_sent` (or `link_sent`).
     *
     * @param array{email: string, redirectUrl?: string}|array{identifier: string, redirectUrl?: string} $input
     * @return array{status: string}
     */
    public function startPasswordReset(array $input): array
    {
        if (isset($input['identifier'])) {
            $identifier = trim((string) $input['identifier']);
            $body = ['identifier' => $identifier];
            $host = $this->hostForIdentifier($identifier);
        } else {
            $body = ['email' => $input['email']];
            $host = $this->hostForEmail($input['email']);
        }
        if (($input['redirectUrl'] ?? '') !== '') {
            $body['redirect_url'] = $input['redirectUrl'];
        }
        $result = $this->post('/v1/client/password_reset', $body, $host);
        return Support::status($result, 'code_sent');
    }

    /**
     * Sets the new password with the code (`email` or `identifier`, as the reset started), ends
     * all other sessions and signs in.
     *
     * @param array{email: string, code: string, password: string}|array{identifier: string, code: string, password: string} $input
     * @return array{status: 'signed_in', user: User}|array{status: 'mfa_required'|'mfa_setup_required', mfaToken: string, factors?: list<string>}|array{status: 'requirements', requirements: list<string>, details: array{fields: list<string>, identifiers: list<string>, verify: list<array<string, mixed>>}, requirementsToken: string, expiresIn: int, user: ?User}
     */
    public function confirmPasswordReset(array $input): array
    {
        if (isset($input['identifier'])) {
            $identifier = trim((string) $input['identifier']);
            return $this->completeSignIn(
                '/v1/client/password_reset/confirm',
                ['identifier' => $identifier, 'code' => $input['code'], 'password' => $input['password']],
                $this->hostForIdentifier($identifier)
            );
        }
        return $this->completeSignIn('/v1/client/password_reset/confirm', $input, $this->hostForEmail($input['email']));
    }

    /**
     * A valid access token, refreshed first when it expires within 60 seconds; null when signed
     * out. Reentrant calls share one refresh.
     */
    public function getToken(): ?string
    {
        $session = $this->session;
        if ($session === null) {
            return null;
        }
        if ($session['expires_at'] - (int) (microtime(true) * 1000) > 60_000) {
            return $session['access_token'];
        }
        return $this->refresh();
    }

    /** Forces a refresh. Signs out on an invalid refresh token. */
    public function refresh(): ?string
    {
        if ($this->refreshing) {
            // Re-entrant call while a refresh is already in flight on this call stack: reuse the
            // outcome instead of issuing a second HTTP request.
            return $this->session['access_token'] ?? null;
        }

        $this->refreshing = true;
        try {
            return $this->doRefresh();
        } finally {
            $this->refreshing = false;
        }
    }

    private function doRefresh(): ?string
    {
        $session = $this->session;
        if ($session === null) {
            return null;
        }
        try {
            $data = $this->atAccountHost('POST', '/v1/client/token', ['refresh_token' => $session['refresh_token']], null) ?? [];
            if (self::isRequirements($data)) {
                // The account owes something now (e.g. a field became required): not signed
                // in any more until it is done.
                $host = $this->sessionHost();
                $this->clear();
                $this->holdRequirements($data + ['user' => $session['user']->toArray()], $host);
                return null;
            }
            $tokens = TokenPair::fromArray($data);
            $this->save($session['user'], $tokens);
            return $tokens->accessToken;
        } catch (FoxLoginError $e) {
            if ($e->getStatus() === 401) {
                $this->clear();
                return null;
            }
            throw $e;
        }
    }

    /**
     * The signed-in user, fresh from the server, with their profile. Updates the stored user.
     * Also works while a sign-in waits for requirements (with its restricted token). Throws
     * `signed_out` (401) when nobody is signed in.
     */
    public function getProfile(): User
    {
        return $this->profileRequest('GET', null);
    }

    /**
     * The signed-in user changes their own details: `name` and the application's user fields
     * marked "user can edit". `null` (or `''`) removes a value unless the field is required.
     * Errors: `field_not_editable`, `missing_field`, `invalid_field` (400), `field_taken` (409),
     * `identifier_change_2fa_required` (409: email, phone and username change through
     * `Identifiers::startIdentifierChange()` with a strong second factor; `getDetails()` has
     * `field`, `factors` and `steps` `['factor', 'new_code']`); `getDetails()['field']` names
     * the field. Updates
     * the stored user. While a sign-in waits for `data_required`, this fills in what it owes;
     * then call `completeRequirements()`.
     *
     * ```php
     * $fox->updateProfile(['name' => 'Ece', 'profile' => ['company' => 'Anka']]);
     * ```
     *
     * @param array{name?: string|null, profile?: array<string, mixed>} $input
     */
    public function updateProfile(array $input): User
    {
        $body = [];
        if (array_key_exists('name', $input)) {
            $body['name'] = $input['name'];
        }
        if (array_key_exists('profile', $input)) {
            $body['profile'] = $input['profile'];
        }
        return $this->profileRequest('PATCH', $body);
    }

    /**
     * @param array<string, mixed>|null $body
     */
    private function profileRequest(string $method, ?array $body): User
    {
        $data = $this->bearerCall($method, '/v1/client/profile', $body) ?? [];
        $user = User::fromArray($data);
        $this->replaceUser($user);
        return $user;
    }

    /**
     * @internal Used by the feature units; not part of the public API.
     *
     * The host of the region a token names (`prt_tr_…`, `fit_eu_…`), or the entry host.
     */
    public function hostOfToken(string $token, string $prefix): string
    {
        if (preg_match('/^(prt|fit)_([a-z]{2})_/', $token, $m) === 1 && $m[1] === $prefix) {
            return $this->hostOf($m[2]);
        }
        return $this->entryHost();
    }

    /**
     * @internal Used by the feature units; not part of the public API.
     *
     * The host to retry at for a 409 `wrong_region` answer, or null.
     */
    public function wrongRegionHost(FoxLoginError $e): ?string
    {
        $host = $e->getDetails()['host'] ?? null;
        if ($e->getErrorCode() !== 'wrong_region' || !is_string($host) || $host === '') {
            return null;
        }
        $region = strtoupper((string) ($e->getDetails()['region'] ?? ''));
        return $this->hostOverrides[$region] ?? rtrim($host, '/');
    }

    /**
     * @internal Used by the feature units; not part of the public API.
     *
     * A call for the signed-in user, at their region. Throws `signed_out` (401) without a session.
     *
     * @param array<string, mixed>|null $body
     * @return array<string, mixed>|null
     */
    public function authed(string $method, string $path, ?array $body = null): ?array
    {
        $token = $this->getToken();
        if ($token === null) {
            throw new FoxLoginError(401, 'signed_out', 'Sign in first.');
        }
        return $this->atAccountHost($method, $path, $body, $token);
    }


    /**
     * Sign-up in steps, step 1: sends a code to `email` or `phone` (or `identifier`, what the
     * user typed). Always resolves to `['status' => 'verification_sent']` (with `channel` when
     * the server sends it), also when the value already has an account. Goes to the region of
     * `country` (following one `wrong_region` answer). A malformed email or phone throws
     * `invalid_email` / `invalid_phone` (status 0) before anything is sent. A username-only
     * sign-up needs no code: call `completeSignUp()` with `username` and `country` directly.
     *
     * @param array{email?: string, phone?: string, identifier?: string, country: string} $input
     * @return array{status: string, channel?: string}
     */
    public function startSignUp(array $input): array
    {
        $body = array_intersect_key(self::identifierFields($input), ['email' => true, 'phone' => true]);
        if ($body === [] && is_string($input['identifier'] ?? null) && trim($input['identifier']) !== '') {
            $body = ['identifier' => trim($input['identifier'])];
        }
        if ($body === []) {
            throw self::missingIdentifier();
        }
        $body['country'] = (string) $input['country'];
        [$result, $host] = $this->postToCountry('/v1/client/sign_up/start', $body, (string) $input['country']);
        $this->rememberHost($body, $host);
        return self::sent($result);
    }

    /**
     * Step 2 (optional): is the code right? Resolves to `['status' => 'code_valid']`; the code
     * stays usable for `completeSignUp()`. A wrong code throws.
     *
     * @param array{email?: string, phone?: string, identifier?: string, code: string} $input
     * @return array{status: string}
     */
    public function checkSignUpCode(array $input): array
    {
        [$named, $host] = $this->namedValue($input);
        $result = $this->post('/v1/client/sign_up/code', $named + ['code' => $input['code']], $host);
        return Support::status($result, 'code_valid');
    }

    /**
     * Step 3: creates the account with the code (plus `password`, `username`, `name` and the
     * values of the application's user fields in `profile`) and signs in. Name the value the
     * code went to with `email`, `phone` or `identifier`. A username-only sign-up sends no code:
     * `username` and `country` (required then) and no email/phone. A malformed profile phone or
     * username throws (status 0) before anything is sent.
     *
     * @param array{email?: string, phone?: string, identifier?: string, code?: string, password?: string, username?: string, name?: string, profile?: array<string, mixed>, country?: string} $input
     * @return array{status: 'signed_in', user: User}|array{status: 'mfa_required'|'mfa_setup_required', mfaToken: string, factors?: list<string>}|array{status: 'requirements', requirements: list<string>, details: array{fields: list<string>, identifiers: list<string>, verify: list<array<string, mixed>>}, requirementsToken: string, expiresIn: int, user: ?User}
     */
    public function completeSignUp(array $input): array
    {
        self::refuseLabels($input['labels'] ?? null);
        Support::checkProfilePhone(is_array($input['profile'] ?? null) ? $input['profile'] : null);
        $username = array_intersect_key(self::identifierFields(['username' => $input['username'] ?? null]), ['username' => true]);
        $hasChannel = array_filter(
            [$input['email'] ?? null, $input['phone'] ?? null, $input['identifier'] ?? null],
            static fn ($v): bool => is_string($v) && trim($v) !== ''
        ) !== [];
        if ($hasChannel) {
            [$body, $host] = $this->namedValue($input);
        } elseif ($username !== []) {
            if (!isset($input['country'])) {
                throw new FoxLoginError(0, 'missing_field', 'country: a username-only sign-up needs the country.', false, null, null, ['field' => 'country']);
            }
            $body = [];
            $host = $this->hostOf($this->regionForCountry((string) $input['country']));
        } else {
            throw self::missingIdentifier();
        }
        $body += $username;
        foreach (['code', 'password', 'name', 'profile', 'country'] as $key) {
            if (isset($input[$key])) {
                $body[$key] = $input[$key];
            }
        }
        if ($hasChannel) {
            return $this->completeSignIn('/v1/client/sign_up/complete', $body, $host);
        }
        try {
            return $this->completeSignIn('/v1/client/sign_up/complete', $body, $host);
        } catch (FoxLoginError $e) {
            return $this->completeSignIn('/v1/client/sign_up/complete', $body, $this->wrongRegionHost($e) ?? throw $e);
        }
    }


    /**
     * Whether the token of a password reset link (`prt_…`) is still usable:
     * `['status' => 'valid']`. Sent to the region the token names.
     *
     * @param array{token: string} $input
     * @return array{status: string}
     */
    public function checkPasswordResetLink(array $input): array
    {
        $token = (string) $input['token'];
        return Support::status($this->post('/v1/client/password_reset/link/check', ['token' => $token], $this->hostOfToken($token, 'prt')), 'valid');
    }

    /**
     * Sets the new password with the token of a reset link, ends all other sessions and signs in.
     *
     * @param array{token: string, password: string} $input
     * @return array{status: 'signed_in', user: User}|array{status: 'mfa_required'|'mfa_setup_required', mfaToken: string, factors?: list<string>}
     */
    public function confirmPasswordResetLink(array $input): array
    {
        $token = (string) $input['token'];
        return $this->completeSignIn(
            '/v1/client/password_reset/link/confirm',
            ['token' => $token, 'password' => $input['password']],
            $this->hostOfToken($token, 'prt')
        );
    }

    /** Ends the session on the server and locally. */
    public function signOut(): void
    {
        $session = $this->session;
        $host = $this->sessionHost();
        $this->dropPending();
        $this->clear();
        if ($session !== null) {
            try {
                $this->post('/v1/client/sign_out', ['refresh_token' => $session['refresh_token']], $host);
            } catch (FoxLoginError $e) {
                // Already signed out locally; the server session expires on its own.
            }
        }
    }

    // ---- Internal: used by the feature units (FoxLogin\Frontend\*); not part of the public API ----

    /** @internal The publishable key. */
    public function publishableKey(): string
    {
        return $this->key;
    }

    /**
     * @internal A raw JSON request with this client's HTTP transport.
     *
     * @param array<string, string> $headers
     * @param array<string, mixed>|null $body
     * @return array<string, mixed>|null
     */
    public function sendRequest(string $method, string $url, array $headers, ?array $body = null, bool $typed = true): ?array
    {
        return $this->http->request($method, $url, $headers, $body, $typed);
    }

    /** @internal The host that issued an MFA token (the entry host when unknown). */
    public function mfaHost(string $mfaToken): string
    {
        return $this->mfaHosts[$mfaToken] ?? $this->entryHost();
    }

    /**
     * @internal Stores the session a second-factor call returned, at the host that issued the
     * MFA token, and forgets the token.
     *
     * @param array<string, mixed> $data
     */
    public function finishMfa(string $mfaToken, array $data): User
    {
        $host = $this->mfaHost($mfaToken);
        unset($this->mfaHosts[$mfaToken]);
        if (self::isRequirements($data)) {
            throw $this->requirementsInstead($data, $host);
        }
        $this->dropPending();
        $session = Session::fromArray($data);
        $this->save($session->user, $session->tokens, $host);
        return $session->user;
    }

    /** @internal The stored session's id; null when signed out or stored before 0.10.0. */
    public function sessionId(): ?string
    {
        $id = $this->session['session_id'] ?? null;
        return is_string($id) && $id !== '' ? $id : null;
    }

    /**
     * @internal Replaces the stored access token with the one a step-up returned.
     *
     * @param array<string, mixed> $r
     */
    public function applyStepUp(array $r): void
    {
        if (is_string($r['access_token'] ?? null) && $r['access_token'] !== '' && $this->session !== null) {
            $this->session['access_token'] = $r['access_token'];
            $this->session['expires_at'] = (int) (microtime(true) * 1000) + (int) ($r['expires_in'] ?? 0) * 1000;
            if (is_string($r['session_id'] ?? null) && $r['session_id'] !== '') {
                $this->session['session_id'] = $r['session_id'];
            }
            $this->persist();
        }
    }
}
