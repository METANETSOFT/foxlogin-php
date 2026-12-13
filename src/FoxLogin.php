<?php

declare(strict_types=1);

namespace FoxLogin;

use FoxLogin\Http\JsonClient;
use GuzzleHttp\Client;
use GuzzleHttp\ClientInterface;

/**
 * End-user client: sign-up, sign-in, sessions. One instance per application.
 *
 * ```php
 * $fox = new FoxLogin(['publishableKey' => 'pk_live_eu_...']);
 * $fox->signUp(['email' => $email, 'password' => $password, 'country' => 'TR']);
 * $fox->verifySignUp(['email' => $email, 'code' => $code]);
 * $token = $fox->getToken(); // send to your backend as Bearer
 * ```
 *
 * Users are stored in their country's region; every call goes to the right region host on its
 * own (sign-up to the country's region, sign-in and codes to the address's region, session calls
 * to the user's region).
 */
final class FoxLogin
{
    private const SOCIAL_PROVIDERS = ['google', 'microsoft', 'github', 'apple'];
    private const HOSTED_PAGES = ['sign-in', 'sign-up', 'reset-password'];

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
    private Discovery $discovery;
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

    /**
     * @param array<string, mixed> $body
     * @return array<string, mixed>|null
     */
    private function post(string $path, array $body, ?string $host = null): ?array
    {
        return $this->http->request(
            'POST',
            ($host ?? $this->entryHost()) . $path,
            ['X-Fox-Publishable-Key' => $this->key],
            $body
        );
    }

    /**
     * Host of a region: an override (`regionHosts`; `baseUrl` for the publishable key's region),
     * the discovery document, the application's map, or `https://<region>.auth.foxlogin.app`.
     */
    private function hostOf(string $region): string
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

    /** The publishable key's region host (or `baseUrl`). */
    private function entryHost(): string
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

    /** A URL a builder made with a built-in path, with the document's path. */
    private function pageUrl(string $url): string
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
     * The region host where this address signs in (asks Fox Login once per address and caches
     * it). Fox Login answers without telling whether the address has an account.
     */
    private function hostForEmail(string $email): string
    {
        return $this->locateHost(['email' => $email], strtolower(trim($email)));
    }

    /** The region host of the user with this phone number (SMS sign-in); cached like emails. */
    private function hostForPhone(string $phone): string
    {
        return $this->locateHost(['phone' => $phone], 'phone:' . (Validate::normalizePhone($phone) ?? trim($phone)));
    }

    /** The region host of the user with this username (username sign-in); cached like emails. */
    private function hostForUsername(string $username): string
    {
        return $this->locateHost(['username' => $username], 'username:' . strtolower(trim($username)));
    }

    /**
     * @param array{email?: string, phone?: string, username?: string} $body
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
     * The region an account lives in, by its email, phone number or (since 0.11) username: one
     * of them. Fox Login answers without telling whether the account exists. `signIn()` does
     * this for you.
     *
     * ```php
     * $fox->locate(['username' => 'ece']); // ['region' => 'TR', 'host' => 'https://tr.auth.foxlogin.app']
     * ```
     *
     * @param array{email: string}|array{phone: string}|array{username: string} $input
     * @return array{region: string, host: string}
     */
    public function locate(array $input): array
    {
        $body = array_intersect_key($input, ['email' => true, 'phone' => true, 'username' => true]);
        $r = $this->post('/v1/client/locate', $body) ?? [];
        $region = is_string($r['region'] ?? null) ? strtoupper($r['region']) : '';
        $host = $this->hostOverrides[$region] ?? (is_string($r['host'] ?? null) ? rtrim($r['host'], '/') : '');
        return ['region' => $region, 'host' => $host];
    }

    /**
     * Host of the region the signed-in account lives in: every call after sign-in (refresh,
     * sign-out, profile, password, sessions, MFA, step-up, passkeys, SMS) goes there, whichever
     * host the sign-in went to. A host learned from `409 wrong_region` wins. The entry host when
     * signed out.
     */
    private function sessionHost(): string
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
     * A call after sign-in at the account's host (`$token` null sends no Authorization); follows
     * one `409 wrong_region` and remembers the host it names.
     *
     * @param array<string, mixed>|null $body
     * @return array<string, mixed>|null
     */
    private function atAccountHost(string $method, string $path, ?array $body, ?string $token, bool $typed = true): ?array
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
     * Always resolves to `['status' => 'verification_sent']`, also when the address already has
     * an account. `profile` holds the values of the application's user fields (see
     * `getAppConfig()`). The sign-up goes to the region of `country`. A malformed email
     * (`invalid_email`) or profile phone (`invalid_field`, see `Validate::normalizePhone()`) is
     * rejected before anything is sent, with status 0 and `getDetails()['field']`.
     *
     * @param array{email: string, password: string, country: string, name?: string, profile?: array<string, mixed>} $input
     * @return array{status: string}
     */
    public function signUp(array $input): array
    {
        if (!Validate::isValidEmail((string) ($input['email'] ?? ''))) {
            throw new FoxLoginError(0, 'invalid_email', 'Enter a valid email address.', false, null, null, ['field' => 'email']);
        }
        $phone = $input['profile']['phone'] ?? null;
        if (is_string($phone) && trim($phone) !== '' && Validate::normalizePhone($phone) === null) {
            throw self::invalidPhone();
        }

        // The user is stored in their country's region: send the sign-up to that region's host.
        $host = $this->hostOf($this->regionForCountry((string) $input['country']));
        try {
            $result = $this->post('/v1/client/sign_up', $input, $host);
        } catch (FoxLoginError $e) {
            $wrongHost = $e->getDetails()['host'] ?? null;
            if ($e->getErrorCode() !== 'wrong_region' || !is_string($wrongHost)) {
                throw $e;
            }
            $region = strtoupper((string) ($e->getDetails()['region'] ?? ''));
            $host = $this->hostOverrides[$region] ?? rtrim($wrongHost, '/');
            $result = $this->post('/v1/client/sign_up', $input, $host);
        }
        $this->emailHosts[strtolower(trim((string) $input['email']))] = $host;
        /** @var array{status: string} $result */
        $result = is_array($result) && isset($result['status']) ? $result : ['status' => 'verification_sent'];
        return $result;
    }

    /**
     * Posts a sign-in-shaped request and returns either the signed-in user (stored) or a
     * second-factor step (nothing stored): `mfa_required` (ask for the code, then `verifyMfa()`)
     * or `mfa_setup_required` (the application requires 2FA and the user has none yet: show
     * `setupTotp(['mfaToken' => ...])`, then `enableTotp(['code' => ..., 'mfaToken' => ...])`
     * signs in).
     *
     * Both second-factor steps carry `factors` when the server sends them: what the user has
     * (`totp`, `sms`, `passkey`), or may set up. Older servers leave it out.
     *
     * @param array<string, mixed> $body
     * @return array{status: 'signed_in', user: User}|array{status: 'mfa_required'|'mfa_setup_required', mfaToken: string, factors?: list<string>}
     */
    private function completeSignIn(string $path, array $body, ?string $host = null): array
    {
        $host ??= $this->entryHost();
        $data = $this->post($path, $body, $host) ?? [];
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
        $session = Session::fromArray($data);
        // The session belongs to the user's region (a Google sign-up may be created elsewhere).
        $sessionHost = $session->user->region !== '' ? $this->hostOf($session->user->region) : $host;
        $this->save($session->user, $session->tokens, $sessionHost);
        return ['status' => 'signed_in', 'user' => $session->user];
    }

    /**
     * @param array{email: string, code: string} $input
     * @return array{status: 'signed_in', user: User}|array{status: 'mfa_required'|'mfa_setup_required', mfaToken: string}
     */
    public function verifySignUp(array $input): array
    {
        return $this->completeSignIn('/v1/client/sign_up/verify', $input, $this->hostForEmail($input['email']));
    }

    /**
     * Password sign-in. `identifier` (since 0.11) is the email, or the username where the
     * application's `sign_in.username` is on; `email` keeps working. A wrong or unknown
     * username answers like a wrong password (`401 invalid_credentials`).
     *
     * ```php
     * $fox->signIn(['identifier' => 'ece', 'password' => '…']);
     * $fox->signIn(['email' => 'ece@example.com', 'password' => '…']);
     * ```
     *
     * @param array{email: string, password: string}|array{identifier: string, password: string} $input
     * @return array{status: 'signed_in', user: User}|array{status: 'mfa_required'|'mfa_setup_required', mfaToken: string}
     */
    public function signIn(array $input): array
    {
        if (!isset($input['identifier'])) {
            return $this->completeSignIn('/v1/client/sign_in', $input, $this->hostForEmail($input['email']));
        }
        $identifier = (string) $input['identifier'];
        if (str_contains($identifier, '@')) {
            $host = $this->hostForEmail($identifier);
        } elseif ($this->appConfigOrNull()?->usernameSignIn() === true) {
            $host = $this->hostForUsername($identifier);
        } else {
            $host = $this->entryHost();
        }
        return $this->completeSignIn(
            '/v1/client/sign_in',
            ['identifier' => $identifier, 'password' => $input['password']],
            $host
        );
    }

    /**
     * Second step when a sign-in-shaped call returned `mfa_required`: a TOTP, recovery or SMS
     * code. `factor` names it (`totp`, `recovery`, or `sms` after `sendMfaSmsCode()`); left out,
     * the server decides. Stores the session.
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
        $session = Session::fromArray($data);
        $this->save($session->user, $session->tokens, $host);
        return $session->user;
    }

    /**
     * Starts two-factor setup: returns the secret and an `otpauth://` URL to show as a QR code.
     * For the signed-in user, or with `mfaToken` from `mfa_setup_required` during a sign-in in an
     * application that requires 2FA. Not active until `enableTotp()`.
     *
     * @param array{mfaToken?: string} $input
     * @return array{secret: string, otpauthUrl: string}
     */
    public function setupTotp(array $input = []): array
    {
        $r = $this->mfaCall('/v1/client/mfa/totp/setup', [], $input['mfaToken'] ?? null) ?? [];
        return ['secret' => (string) ($r['secret'] ?? ''), 'otpauthUrl' => (string) ($r['otpauth_url'] ?? '')];
    }

    /**
     * Turns 2FA on with the first code from the authenticator app. Returns the one-time recovery
     * codes (empty when the application turned them off) — show them once. With `mfaToken` the
     * waiting sign-in finishes too (the session is stored) and `user` is the signed-in user.
     *
     * @param array{code: string, mfaToken?: string} $input
     * @return array{recoveryCodes: list<string>, user: ?User}
     */
    public function enableTotp(array $input): array
    {
        $mfaToken = $input['mfaToken'] ?? null;
        $r = $this->mfaCall('/v1/client/mfa/totp/enable', ['code' => $input['code']], $mfaToken) ?? [];
        $user = null;
        if ($mfaToken !== null && $mfaToken !== '' && isset($r['user'], $r['access_token'])) {
            $host = $this->mfaHosts[$mfaToken] ?? $this->entryHost();
            unset($this->mfaHosts[$mfaToken]);
            $session = Session::fromArray($r);
            $this->save($session->user, $session->tokens, $host);
            $user = $session->user;
        }
        $codes = is_array($r['recovery_codes'] ?? null) ? array_values(array_map('strval', $r['recovery_codes'])) : [];
        return ['recoveryCodes' => $codes, 'user' => $user];
    }

    /**
     * Turns 2FA off for the signed-in user; needs a current code (or a recovery code).
     *
     * @param array{code: string} $input
     */
    public function disableTotp(array $input): void
    {
        $this->mfaCall('/v1/client/mfa/totp/disable', ['code' => $input['code']]);
    }

    /**
     * A 2FA call with the access token, or (during a sign-in) with the setup `mfaToken` at the
     * host that issued it.
     *
     * @param array<string, mixed> $body
     * @return array<string, mixed>|null
     */
    private function mfaCall(string $path, array $body, ?string $mfaToken = null): ?array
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
     * SMS sign-in, step 1: sends a 6-digit code to the user with this phone number (international
     * format, e.g. `+905321234567`). Always resolves to `['status' => 'code_sent']`, also when no
     * account has the number. Needs SMS sign-in turned on for the application. A malformed number
     * is rejected before sending (`invalid_field`, status 0).
     *
     * @param array{phone: string} $input
     * @return array{status: string}
     */
    public function sendSmsCode(array $input): array
    {
        $phone = Validate::normalizePhone((string) ($input['phone'] ?? ''));
        if ($phone === null) {
            throw self::invalidPhone();
        }
        /** @var array{status: string} $result */
        $result = $this->post('/v1/client/sign_in/sms', ['phone' => $phone], $this->hostForPhone($phone)) ?? ['status' => 'code_sent'];
        return $result;
    }

    /**
     * SMS sign-in, step 2: the code from the SMS signs the user in (or asks for 2FA).
     *
     * @param array{phone: string, code: string} $input
     * @return array{status: 'signed_in', user: User}|array{status: 'mfa_required'|'mfa_setup_required', mfaToken: string}
     */
    public function signInWithSms(array $input): array
    {
        $phone = Validate::normalizePhone($input['phone']) ?? $input['phone'];
        return $this->completeSignIn(
            '/v1/client/sign_in/sms/verify',
            ['phone' => $phone, 'code' => $input['code']],
            $this->hostForPhone($phone)
        );
    }

    private static function invalidPhone(): FoxLoginError
    {
        return new FoxLoginError(
            0,
            'invalid_field',
            'phone: an international number such as +905321234567.',
            false,
            null,
            null,
            ['field' => 'phone']
        );
    }

    /**
     * Emails a sign-in code. Always resolves to `['status' => 'code_sent']`.
     *
     * @param array{email: string} $input
     * @return array{status: string}
     */
    public function sendSignInCode(array $input): array
    {
        /** @var array{status: string} $result */
        $result = $this->post('/v1/client/sign_in/email_code', $input, $this->hostForEmail($input['email'])) ?? [];
        return $result;
    }

    /**
     * Signs in with the emailed code (passwordless).
     *
     * @param array{email: string, code: string} $input
     * @return array{status: 'signed_in', user: User}|array{status: 'mfa_required'|'mfa_setup_required', mfaToken: string}
     */
    public function signInWithCode(array $input): array
    {
        return $this->completeSignIn('/v1/client/sign_in/email_code/verify', $input, $this->hostForEmail($input['email']));
    }

    /**
     * Emails a password reset. When the application resets by link
     * (`getAppConfig()->passwordReset['method'] === 'link'`), the email links to `redirectUrl`
     * (one of the application's redirect URLs) with a `prt_…` token: read it there and call
     * `confirmPasswordResetLink()`. Resolves to `code_sent` (or `link_sent`).
     *
     * @param array{email: string, redirectUrl?: string} $input
     * @return array{status: string}
     */
    public function startPasswordReset(array $input): array
    {
        $body = ['email' => $input['email']];
        if (($input['redirectUrl'] ?? '') !== '') {
            $body['redirect_url'] = $input['redirectUrl'];
        }
        $result = $this->post('/v1/client/password_reset', $body, $this->hostForEmail($input['email']));
        return self::status($result, 'code_sent');
    }

    /**
     * Sets the new password with the emailed code, ends all other sessions and signs in.
     *
     * @param array{email: string, code: string, password: string} $input
     * @return array{status: 'signed_in', user: User}|array{status: 'mfa_required'|'mfa_setup_required', mfaToken: string}
     */
    public function confirmPasswordReset(array $input): array
    {
        return $this->completeSignIn('/v1/client/password_reset/confirm', $input, $this->hostForEmail($input['email']));
    }

    /**
     * The URL that starts Google sign-in; redirect the browser to it. `redirectUri` must be one of
     * the application's redirect URLs. Fox Login picks the Google app itself (its own, or the
     * application's own when set up in the dashboard), so the URL is the same in both modes.
     * Keep `state` in the user's session and compare it on return.
     *
     * @param array{redirectUri: string, state?: string, country?: string} $input
     */
    public function googleSignInUrl(array $input): string
    {
        return $this->oauthSignInUrl(['provider' => 'google'] + $input);
    }

    /**
     * The URL that starts sign-in with `provider` (`google`, `microsoft`, `github` or `apple`);
     * redirect the browser to it. The return is handled by `handleRedirect()` the same way for
     * every provider. Any other provider throws `invalid_provider` (status 0,
     * `getDetails()['field'] === 'provider'`).
     *
     * @param array{provider: string, redirectUri: string, state?: string, country?: string} $input
     */
    public function oauthSignInUrl(array $input): string
    {
        $provider = (string) ($input['provider'] ?? '');
        if (!in_array($provider, self::SOCIAL_PROVIDERS, true)) {
            throw new FoxLoginError(0, 'invalid_provider', 'Provider must be one of: google, microsoft, github, apple.', false, null, null, ['field' => 'provider']);
        }
        $query = ['publishable_key' => $this->key, 'redirect_uri' => $input['redirectUri']];
        if (($input['state'] ?? '') !== '') {
            $query['state'] = $input['state'];
        }
        if (($input['country'] ?? '') !== '') {
            $query['country'] = $input['country'];
        }
        return $this->pageUrl($this->entryHost() . '/v1/oauth/' . $provider . '/start?' . http_build_query($query, '', '&', PHP_QUERY_RFC3986));
    }

    /**
     * Call on the redirect URI with its query parameters (`$_GET`), for every provider and for
     * magic links. Returns `null` when they are not a Fox Login return; a magic link
     * (`fox_magic`) signs in without a state check (it may be opened in another browser than the
     * one that asked for it); otherwise signs in (`signed_in` / `mfa_required` /
     * `mfa_setup_required`, the code is exchanged at `fox_region`), or, for a new user, asks
     * first: `country_required` (the country) or `profile_required` (the application's required
     * fields in `fields`, plus the country when `country` is null). Then call
     * `completeGoogleSignUp()`. Throws `FoxLoginError` with the code from `fox_error` when the
     * sign-in did not finish, and `invalid_state` when `$expectedState` (the state you kept in
     * the user's session) is given and does not match.
     *
     * ```php
     * $r = $fox->handleRedirect($_GET, $_SESSION['fox_state'] ?? null);
     * ```
     *
     * @param array<string, mixed> $query
     * @return array{status: 'signed_in', user: User}|array{status: 'mfa_required'|'mfa_setup_required', mfaToken: string}|array{status: 'country_required', ticket: string}|array{status: 'profile_required', ticket: string, fields: list<string>, country: ?string}|null
     */
    public function handleRedirect(array $query, ?string $expectedState = null): ?array
    {
        $q = static fn (string $k): ?string => isset($query[$k]) && is_string($query[$k]) ? $query[$k] : null;
        if ($q('fox_code') === null && $q('fox_status') === null && $q('fox_error') === null && $q('fox_magic') === null) {
            return null;
        }
        $magic = $q('fox_magic');
        if ($magic !== null && $magic !== '') {
            return $this->signInWithMagicLink(['token' => $magic, 'region' => $q('fox_region')]);
        }
        if ($expectedState !== null && $expectedState !== '' && $q('state') !== $expectedState) {
            throw new FoxLoginError(400, 'invalid_state', 'The sign-in did not start in this browser. Start again.');
        }
        $err = $q('fox_error');
        if ($err !== null && $err !== '') {
            throw new FoxLoginError(400, $err, "The sign-in did not finish ({$err}).", $err !== 'access_denied' && $err !== 'email_not_verified');
        }
        $status = $q('fox_status');
        if ($status === 'country_required') {
            return ['status' => 'country_required', 'ticket' => $q('fox_ticket') ?? ''];
        }
        if ($status === 'profile_required') {
            $country = $q('fox_country');
            return [
                'status' => 'profile_required',
                'ticket' => $q('fox_ticket') ?? '',
                'fields' => array_values(array_filter(explode(',', $q('fox_fields') ?? ''), static fn (string $f): bool => $f !== '')),
                'country' => $country !== null && $country !== '' ? $country : null,
            ];
        }
        return $this->exchangeGoogleCode($q('fox_code') ?? '', $q('fox_region'));
    }

    /**
     * On the redirect URI: exchanges the `fox_code` query parameter for a session; returns
     * `signed_in` or `mfa_required` like `signIn()`. When the return carries
     * `fox_status=country_required` and `fox_ticket` instead, ask the user's country and call
     * `completeGoogleSignUp()`; `fox_error` means the sign-in did not finish.
     *
     * Pass the `fox_region` query parameter as `$region`: the code was issued by the user's region,
     * which may not be the entry one.
     *
     * ```php
     * $fox->exchangeGoogleCode($_GET['fox_code'], $_GET['fox_region'] ?? null);
     * ```
     *
     * @return array{status: 'signed_in', user: User}|array{status: 'mfa_required'|'mfa_setup_required', mfaToken: string}
     */
    public function exchangeGoogleCode(string $code, ?string $region = null): array
    {
        $host = $region !== null && $region !== '' ? $this->hostOf($region) : $this->entryHost();
        return $this->completeSignIn('/v1/client/oauth/token', ['code' => $code], $host);
    }

    /**
     * New Google user: creates the account and signs in. `country` is needed unless the redirect
     * carried one; `profile` holds the required fields from `profile_required` (and optional
     * ones). Field errors (`missing_field`, `invalid_field`, `field_taken`) can be fixed and sent
     * again with the same ticket; a malformed profile phone is rejected before sending.
     *
     * @param array{ticket: string, country?: string, profile?: array<string, mixed>} $input
     * @return array{status: 'signed_in', user: User}|array{status: 'mfa_required'|'mfa_setup_required', mfaToken: string}
     */
    public function completeGoogleSignUp(array $input): array
    {
        $phone = $input['profile']['phone'] ?? null;
        if (is_string($phone) && trim($phone) !== '' && Validate::normalizePhone($phone) === null) {
            throw self::invalidPhone();
        }
        $body = ['ticket' => $input['ticket']];
        if (isset($input['country']) && $input['country'] !== '') {
            $body['country'] = $input['country'];
        }
        if (isset($input['profile'])) {
            $body['profile'] = $input['profile'];
        }
        return $this->completeSignIn('/v1/client/oauth/complete', $body);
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
     * Throws `signed_out` (401) when nobody is signed in.
     */
    public function getProfile(): User
    {
        return $this->profileRequest('GET', null);
    }

    /**
     * The signed-in user changes their own details: `name` and the application's user fields
     * marked "user can edit". `null` (or `''`) removes a value unless the field is required.
     * Errors: `field_not_editable`, `missing_field`, `invalid_field` (400), `field_taken` (409);
     * `getDetails()['field']` names the field. Updates the stored user.
     *
     * ```php
     * $fox->updateProfile(['name' => 'Ece', 'profile' => ['username' => 'ece']]);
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
        $token = $this->getToken();
        if ($token === null) {
            throw new FoxLoginError(401, 'signed_out', 'Sign in first.');
        }
        $data = $this->atAccountHost($method, '/v1/client/profile', $body, $token) ?? [];
        $user = User::fromArray($data);
        if ($this->session !== null) {
            $this->session['user'] = $user;
            $this->persist();
            $this->emit();
        }
        return $user;
    }

    /**
     * @param array<string, mixed>|null $result
     * @return array{status: string}
     */
    private static function status(?array $result, string $default): array
    {
        return ['status' => is_string($result['status'] ?? null) ? $result['status'] : $default];
    }

    /** The host of the region a token names (`prt_tr_…`, `fit_eu_…`), or the entry host. */
    private function hostOfToken(string $token, string $prefix): string
    {
        if (preg_match('/^(prt|fit)_([a-z]{2})_/', $token, $m) === 1 && $m[1] === $prefix) {
            return $this->hostOf($m[2]);
        }
        return $this->entryHost();
    }

    /** The host to retry at for a 409 `wrong_region` answer, or null. */
    private function wrongRegionHost(FoxLoginError $e): ?string
    {
        $host = $e->getDetails()['host'] ?? null;
        if ($e->getErrorCode() !== 'wrong_region' || !is_string($host) || $host === '') {
            return null;
        }
        $region = strtoupper((string) ($e->getDetails()['region'] ?? ''));
        return $this->hostOverrides[$region] ?? rtrim($host, '/');
    }

    /**
     * @param array<string, mixed>|null $profile
     */
    private static function checkProfilePhone(?array $profile): void
    {
        $phone = $profile['phone'] ?? null;
        if (is_string($phone) && trim($phone) !== '' && Validate::normalizePhone($phone) === null) {
            throw self::invalidPhone();
        }
    }

    /**
     * A call for the signed-in user, at their region. Throws `signed_out` (401) without a session.
     *
     * @param array<string, mixed>|null $body
     * @return array<string, mixed>|null
     */
    private function authed(string $method, string $path, ?array $body = null): ?array
    {
        $token = $this->getToken();
        if ($token === null) {
            throw new FoxLoginError(401, 'signed_out', 'Sign in first.');
        }
        return $this->atAccountHost($method, $path, $body, $token);
    }

    // ---- Sign-up in steps (SDK contract 0.10) ----

    /**
     * Sign-up in steps, step 1: emails a code to the address. Always resolves to
     * `['status' => 'verification_sent']`, also when the address already has an account. Goes to
     * the region of `country` (following one `wrong_region` answer). A malformed email throws
     * `invalid_email` (status 0) before anything is sent.
     *
     * @param array{email: string, country: string} $input
     * @return array{status: string}
     */
    public function startSignUp(array $input): array
    {
        $email = (string) ($input['email'] ?? '');
        if (!Validate::isValidEmail($email)) {
            throw new FoxLoginError(0, 'invalid_email', 'Enter a valid email address.', false, null, null, ['field' => 'email']);
        }
        $body = ['email' => $email, 'country' => (string) $input['country']];
        $host = $this->hostOf($this->regionForCountry((string) $input['country']));
        try {
            $result = $this->post('/v1/client/sign_up/start', $body, $host);
        } catch (FoxLoginError $e) {
            $host = $this->wrongRegionHost($e) ?? throw $e;
            $result = $this->post('/v1/client/sign_up/start', $body, $host);
        }
        $this->emailHosts[strtolower(trim($email))] = $host;
        return self::status($result, 'verification_sent');
    }

    /**
     * Step 2 (optional): is the emailed code right? Resolves to `['status' => 'code_valid']`; the
     * code stays usable for `completeSignUp()`. A wrong code throws.
     *
     * @param array{email: string, code: string} $input
     * @return array{status: string}
     */
    public function checkSignUpCode(array $input): array
    {
        $result = $this->post(
            '/v1/client/sign_up/code',
            ['email' => $input['email'], 'code' => $input['code']],
            $this->hostForEmail($input['email'])
        );
        return self::status($result, 'code_valid');
    }

    /**
     * Step 3: creates the account with the code and the password (plus `name` and the values of
     * the application's user fields in `profile`) and signs in. A malformed profile phone throws
     * `invalid_field` (status 0) before anything is sent.
     *
     * @param array{email: string, code: string, password: string, name?: string, profile?: array<string, mixed>} $input
     * @return array{status: 'signed_in', user: User}|array{status: 'mfa_required'|'mfa_setup_required', mfaToken: string, factors?: list<string>}
     */
    public function completeSignUp(array $input): array
    {
        self::checkProfilePhone($input['profile'] ?? null);
        $body = ['email' => $input['email'], 'code' => $input['code'], 'password' => $input['password']];
        if (isset($input['name'])) {
            $body['name'] = $input['name'];
        }
        if (isset($input['profile'])) {
            $body['profile'] = $input['profile'];
        }
        return $this->completeSignIn('/v1/client/sign_up/complete', $body, $this->hostForEmail($input['email']));
    }

    // ---- Password reset by link ----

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
        return self::status($this->post('/v1/client/password_reset/link/check', ['token' => $token], $this->hostOfToken($token, 'prt')), 'valid');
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

    // ---- Step-up ----

    /**
     * The signed-in user confirms it is them, with their `password` or a second-factor `code`
     * (TOTP, recovery or SMS; exactly one). The stored access token is replaced with a fresh one
     * whose `auth_time` (and `mfa_time` for a code) is now; the refresh token stays. Call it when
     * your backend answers `step_up_required` (see `TokenVerifier::requireFreshAuth()`), then send
     * the request again. Both or neither throws `invalid_field` (status 0) before anything is sent.
     *
     * @param array{password?: string, code?: string} $input
     * @return array{authTime: int, amr: list<string>, mfa: bool}
     */
    public function stepUp(array $input): array
    {
        $password = (string) ($input['password'] ?? '');
        $code = (string) ($input['code'] ?? '');
        if (($password !== '') === ($code !== '')) {
            throw new FoxLoginError(0, 'invalid_field', 'Give the password or a code, not both.', false, null, null, ['field' => $password !== '' ? 'code' : 'password']);
        }
        $r = $this->authed('POST', '/v1/client/step_up', $password !== '' ? ['password' => $password] : ['code' => $code]) ?? [];
        if (is_string($r['access_token'] ?? null) && $r['access_token'] !== '' && $this->session !== null) {
            $this->session['access_token'] = $r['access_token'];
            $this->session['expires_at'] = (int) (microtime(true) * 1000) + (int) ($r['expires_in'] ?? 0) * 1000;
            if (is_string($r['session_id'] ?? null) && $r['session_id'] !== '') {
                $this->session['session_id'] = $r['session_id'];
            }
            $this->persist();
        }
        return [
            'authTime' => (int) ($r['auth_time'] ?? 0),
            'amr' => is_array($r['amr'] ?? null) ? array_values(array_filter($r['amr'], 'is_string')) : [],
            'mfa' => ($r['mfa'] ?? false) === true,
        ];
    }

    // ---- Invitations ----

    /**
     * What an invitation link (`fit_…` token) invites to: the application, the email (already
     * verified), the country, prefilled name and profile, the fields to fill in and whether a
     * password may or must be set. Sent to the region the token names (following one
     * `wrong_region` answer).
     *
     * @param array{token: string} $input
     * @return array{status: string, application: array{id: string, name: string}, email: string, country: ?string, name: ?string, profile: array<string, mixed>, inviterName: ?string, labels: array<string, string|list<string>>, redirectUrl: ?string, expiresAt: ?string, password: array{allowed: bool, required: bool}, userFields: array<string, mixed>}
     */
    public function lookupInvitation(array $input): array
    {
        $token = (string) $input['token'];
        try {
            $r = $this->post('/v1/client/invitations/lookup', ['token' => $token], $this->hostOfToken($token, 'fit'));
        } catch (FoxLoginError $e) {
            $r = $this->post('/v1/client/invitations/lookup', ['token' => $token], $this->wrongRegionHost($e) ?? throw $e);
        }
        $r ??= [];
        $str = static fn (string $k): ?string => is_string($r[$k] ?? null) ? $r[$k] : null;
        $app = is_array($r['application'] ?? null) ? $r['application'] : [];
        $password = is_array($r['password'] ?? null) ? $r['password'] : [];
        return [
            'status' => $str('status') ?? '',
            'application' => ['id' => (string) ($app['id'] ?? ''), 'name' => (string) ($app['name'] ?? '')],
            'email' => $str('email') ?? '',
            'country' => $str('country'),
            'name' => $str('name'),
            'profile' => is_array($r['profile'] ?? null) ? $r['profile'] : [],
            'inviterName' => $str('inviter_name'),
            'labels' => is_array($r['labels'] ?? null) ? $r['labels'] : [],
            'redirectUrl' => $str('redirect_url'),
            'expiresAt' => $str('expires_at'),
            'password' => ['allowed' => ($password['allowed'] ?? false) === true, 'required' => ($password['required'] ?? false) === true],
            'userFields' => is_array($r['user_fields'] ?? null) ? $r['user_fields'] : [],
        ];
    }

    /**
     * Accepts an invitation: creates the account (the email is already verified) and signs in.
     * `password` when the invitation asks for one. A malformed profile phone throws
     * `invalid_field` (status 0) before anything is sent.
     *
     * @param array{token: string, password?: string, name?: string, profile?: array<string, mixed>} $input
     * @return array{status: 'signed_in', user: User}|array{status: 'mfa_required'|'mfa_setup_required', mfaToken: string, factors?: list<string>}
     */
    public function acceptInvitation(array $input): array
    {
        self::checkProfilePhone($input['profile'] ?? null);
        $token = (string) $input['token'];
        $body = ['token' => $token];
        foreach (['password', 'name', 'profile'] as $k) {
            if (isset($input[$k])) {
                $body[$k] = $input[$k];
            }
        }
        try {
            return $this->completeSignIn('/v1/client/invitations/accept', $body, $this->hostOfToken($token, 'fit'));
        } catch (FoxLoginError $e) {
            return $this->completeSignIn('/v1/client/invitations/accept', $body, $this->wrongRegionHost($e) ?? throw $e);
        }
    }

    // ---- Magic links ----

    /**
     * Emails a sign-in link. `redirectUri` is your page the link returns to (one of the
     * application's redirect URLs), with `fox_magic` and `fox_region` in the query:
     * `handleRedirect($_GET)` signs in there. Always resolves to `['status' => 'link_sent']`.
     *
     * @param array{email: string, redirectUri: string} $input
     * @return array{status: string}
     */
    public function sendMagicLink(array $input): array
    {
        $result = $this->post(
            '/v1/client/sign_in/magic_link',
            ['email' => $input['email'], 'redirect_uri' => $input['redirectUri']],
            $this->hostForEmail($input['email'])
        );
        return self::status($result, 'link_sent');
    }

    /**
     * Signs in with the token of a magic link (`fox_magic`), at the region it names
     * (`fox_region`; left out, the entry host). No state check: the link may be opened in another
     * browser than the one that asked for it.
     *
     * @param array{token: string, region?: ?string} $input
     * @return array{status: 'signed_in', user: User}|array{status: 'mfa_required'|'mfa_setup_required', mfaToken: string, factors?: list<string>}
     */
    public function signInWithMagicLink(array $input): array
    {
        $region = $input['region'] ?? null;
        $host = is_string($region) && trim($region) !== '' ? $this->hostOf($region) : $this->entryHost();
        return $this->completeSignIn('/v1/client/sign_in/magic_link/verify', ['token' => $input['token']], $host);
    }

    // ---- SMS two-factor ----

    /**
     * Texts the code during a sign-in that returned `mfa_required` with `sms` in its `factors`.
     * Then call `verifyMfa(['mfaToken' => ..., 'code' => ..., 'factor' => 'sms'])`.
     *
     * @param array{mfaToken: string} $input
     * @return array{status: string}
     */
    public function sendMfaSmsCode(array $input): array
    {
        $mfaToken = (string) $input['mfaToken'];
        $result = $this->post('/v1/client/sign_in/mfa/sms', ['mfa_token' => $mfaToken], $this->mfaHosts[$mfaToken] ?? $this->entryHost());
        return self::status($result, 'code_sent');
    }

    /**
     * Starts SMS two-factor setup: texts a code to `phone`. For the signed-in user, or with the
     * `mfaToken` of `mfa_setup_required`. A malformed number throws `invalid_field` (status 0)
     * before anything is sent.
     *
     * @param array{phone: string, mfaToken?: string} $input
     * @return array{status: string}
     */
    public function setupSmsMfa(array $input): array
    {
        $phone = Validate::normalizePhone((string) ($input['phone'] ?? ''));
        if ($phone === null) {
            throw self::invalidPhone();
        }
        return self::status($this->mfaCall('/v1/client/mfa/sms/setup', ['phone' => $phone], $input['mfaToken'] ?? null), 'code_sent');
    }

    /**
     * Turns SMS two-factor on with the texted code. With `mfaToken` the waiting sign-in finishes
     * too (the session is stored) and `user` is the signed-in user.
     *
     * @param array{code: string, mfaToken?: string} $input
     * @return array{phone: string, user: ?User}
     */
    public function enableSmsMfa(array $input): array
    {
        $mfaToken = $input['mfaToken'] ?? null;
        $r = $this->mfaCall('/v1/client/mfa/sms/enable', ['code' => $input['code']], $mfaToken) ?? [];
        $user = null;
        if ($mfaToken !== null && $mfaToken !== '' && isset($r['user'], $r['access_token'])) {
            $host = $this->mfaHosts[$mfaToken] ?? $this->entryHost();
            unset($this->mfaHosts[$mfaToken]);
            $session = Session::fromArray($r);
            $this->save($session->user, $session->tokens, $host);
            $user = $session->user;
        }
        return ['phone' => is_string($r['phone'] ?? null) ? $r['phone'] : '', 'user' => $user];
    }

    /**
     * Texts a code to the signed-in user's two-factor phone (to remove the factor, or for
     * `stepUp()`).
     *
     * @return array{status: string}
     */
    public function sendSmsMfaCode(): array
    {
        return self::status($this->mfaCall('/v1/client/mfa/sms/send', []), 'code_sent');
    }

    /**
     * Turns SMS two-factor off for the signed-in user; needs a current code.
     *
     * @param array{code: string} $input
     */
    public function removeSmsMfa(array $input): void
    {
        $this->mfaCall('/v1/client/mfa/sms/remove', ['code' => $input['code']]);
    }

    // ---- Passkeys ----
    // PHP runs on the server: the browser runs the WebAuthn prompt with `options`
    // (navigator.credentials.create / .get with { publicKey: options }) and posts the
    // credential's JSON (credential.toJSON()) back; pass it here as an array or a JSON string.

    /**
     * @param array<string, mixed>|null $r
     * @return array{passkeyToken: string, options: array<string, mixed>, expiresIn: int}
     */
    private static function challenge(?array $r): array
    {
        return [
            'passkeyToken' => (string) ($r['passkey_token'] ?? ''),
            'options' => is_array($r['options'] ?? null) ? $r['options'] : [],
            'expiresIn' => (int) ($r['expires_in'] ?? 0),
        ];
    }

    /**
     * @param array<string, mixed>|null $r
     * @return array{id: string, name: string, backedUp: bool, createdAt: ?string, lastUsedAt: ?string}
     */
    private static function passkey(?array $r): array
    {
        return [
            'id' => (string) ($r['id'] ?? ''),
            'name' => (string) ($r['name'] ?? ''),
            'backedUp' => ($r['backed_up'] ?? false) === true,
            'createdAt' => is_string($r['created_at'] ?? null) ? $r['created_at'] : null,
            'lastUsedAt' => is_string($r['last_used_at'] ?? null) ? $r['last_used_at'] : null,
        ];
    }

    /**
     * @param mixed $credential
     * @return array<string, mixed>
     */
    private static function credential(mixed $credential): array
    {
        if (is_string($credential)) {
            $credential = json_decode($credential, true);
        }
        if (!is_array($credential) || $credential === []) {
            throw new FoxLoginError(0, 'invalid_field', "credential: the authenticator's answer must be a JSON object.", false, null, null, ['field' => 'credential']);
        }
        return $credential;
    }

    /**
     * Step 1 of the signed-in user adding a passkey: the creation options.
     *
     * @return array{passkeyToken: string, options: array<string, mixed>, expiresIn: int}
     */
    public function startPasskeyRegistration(): array
    {
        return self::challenge($this->authed('POST', '/v1/client/passkeys/register/start'));
    }

    /**
     * Step 2: the authenticator's answer. Without `name` the server names the passkey.
     *
     * @param array{passkeyToken: string, credential: array<string, mixed>|string, name?: string} $input
     * @return array{id: string, name: string, backedUp: bool, createdAt: ?string, lastUsedAt: ?string}
     */
    public function finishPasskeyRegistration(array $input): array
    {
        $body = ['passkey_token' => $input['passkeyToken'], 'credential' => self::credential($input['credential'] ?? null)];
        if (($input['name'] ?? '') !== '') {
            $body['name'] = $input['name'];
        }
        return self::passkey($this->authed('POST', '/v1/client/passkeys/register/finish', $body));
    }

    /**
     * The signed-in user's passkeys.
     *
     * @return list<array{id: string, name: string, backedUp: bool, createdAt: ?string, lastUsedAt: ?string}>
     */
    public function listPasskeys(): array
    {
        $r = $this->authed('GET', '/v1/client/passkeys') ?? [];
        $items = is_array($r['data'] ?? null) ? $r['data'] : [];
        return array_values(array_map(static fn (array $p): array => self::passkey($p), array_filter($items, 'is_array')));
    }

    /**
     * Renames one of the signed-in user's passkeys.
     *
     * @param array{id: string, name: string} $input
     * @return array{id: string, name: string, backedUp: bool, createdAt: ?string, lastUsedAt: ?string}
     */
    public function renamePasskey(array $input): array
    {
        return self::passkey($this->authed('PATCH', '/v1/client/passkeys/' . rawurlencode((string) $input['id']), ['name' => $input['name']]));
    }

    /**
     * Removes one of the signed-in user's passkeys.
     *
     * @param array{id: string} $input
     */
    public function deletePasskey(array $input): void
    {
        $this->authed('DELETE', '/v1/client/passkeys/' . rawurlencode((string) $input['id']));
    }

    /**
     * Starts a sign-in with a passkey, with no email typed: the request options.
     *
     * @return array{passkeyToken: string, options: array<string, mixed>, expiresIn: int}
     */
    public function startPasskeySignIn(): array
    {
        return self::challenge($this->http->request(
            'POST',
            $this->entryHost() . '/v1/client/sign_in/passkey',
            ['X-Fox-Publishable-Key' => $this->key]
        ));
    }

    /**
     * Sends the authenticator's answer and signs the user in.
     *
     * @param array{passkeyToken: string, credential: array<string, mixed>|string} $input
     * @return array{status: 'signed_in', user: User}|array{status: 'mfa_required'|'mfa_setup_required', mfaToken: string, factors?: list<string>}
     */
    public function finishPasskeySignIn(array $input): array
    {
        $body = ['passkey_token' => $input['passkeyToken'], 'credential' => self::credential($input['credential'] ?? null)];
        return $this->completeSignIn('/v1/client/sign_in/passkey/verify', $body, $this->entryHost());
    }

    /**
     * The request options for the user's passkey during a sign-in that returned `mfa_required`
     * with `passkey` in its `factors`.
     *
     * @param array{mfaToken: string} $input
     * @return array{passkeyToken: string, options: array<string, mixed>, expiresIn: int}
     */
    public function startPasskeyMfa(array $input): array
    {
        $mfaToken = (string) $input['mfaToken'];
        return self::challenge($this->post('/v1/client/sign_in/mfa/passkey', ['mfa_token' => $mfaToken], $this->mfaHosts[$mfaToken] ?? $this->entryHost()));
    }

    /**
     * Uses the passkey as the second factor: finishes the sign-in, stores the session and
     * returns the user.
     *
     * @param array{mfaToken: string, passkeyToken: string, credential: array<string, mixed>|string} $input
     */
    public function finishPasskeyMfa(array $input): User
    {
        $mfaToken = (string) $input['mfaToken'];
        $body = [
            'mfa_token' => $mfaToken,
            'passkey_token' => $input['passkeyToken'],
            'credential' => self::credential($input['credential'] ?? null),
        ];
        $host = $this->mfaHosts[$mfaToken] ?? $this->entryHost();
        $session = Session::fromArray($this->post('/v1/client/sign_in/mfa/passkey/verify', $body, $host) ?? []);
        unset($this->mfaHosts[$mfaToken]);
        $this->save($session->user, $session->tokens, $host);
        return $session->user;
    }

    // ---- Hosted pages ----

    /**
     * A random PKCE code verifier (43 characters) and its S256 challenge, for the hosted pages.
     * Keep `verifier` (in the user's PHP session) until the return.
     *
     * @return array{verifier: string, challenge: string}
     */
    public static function createPkce(): array
    {
        $verifier = rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
        $challenge = rtrim(strtr(base64_encode(hash('sha256', $verifier, true)), '+/', '-_'), '=');
        return ['verifier' => $verifier, 'challenge' => $challenge];
    }

    /**
     * The URL of a page Fox Login hosts for the application; redirect the browser to it. `page`
     * is `sign-in` (default), `sign-up` or `reset-password`; `locale` `en`, `tr` or `de`. Keep
     * `state` (required) and the PKCE verifier; the page returns to `redirectUri` with `code`,
     * `state` and `fox_region` for `handleHostedRedirect()`.
     *
     * @param array{redirectUri: string, state: string, codeChallenge: string, page?: string, locale?: string} $input
     */
    public function hostedSignInUrl(array $input): string
    {
        $page = ($input['page'] ?? '') !== '' ? (string) $input['page'] : 'sign-in';
        if (!in_array($page, self::HOSTED_PAGES, true)) {
            throw new FoxLoginError(0, 'invalid_field', 'page must be sign-in, sign-up or reset-password.', false, null, null, ['field' => 'page']);
        }
        if (($input['state'] ?? '') === '') {
            throw new FoxLoginError(0, 'invalid_state', 'state is required: keep it and compare it on return.');
        }
        $query = [
            'publishable_key' => $this->key,
            'redirect_uri' => $input['redirectUri'],
            'state' => $input['state'],
            'code_challenge' => $input['codeChallenge'],
            'code_challenge_method' => 'S256',
        ];
        if (($input['locale'] ?? '') !== '') {
            $query['locale'] = $input['locale'];
        }
        return $this->pageUrl($this->entryHost() . '/hosted/' . $page . '?' . http_build_query($query, '', '&', PHP_QUERY_RFC3986));
    }

    /**
     * Exchanges the code a hosted page returned for a session, at the region in `fox_region`
     * (`region`; left out, the entry host). A refused code is `invalid_grant` (400) with
     * `getDetails()['reason']`.
     *
     * @param array{code: string, codeVerifier: string, redirectUri: string, region?: ?string} $input
     * @return array{status: 'signed_in', user: User}|array{status: 'mfa_required'|'mfa_setup_required', mfaToken: string, factors?: list<string>}
     */
    public function exchangeHostedCode(array $input): array
    {
        $region = $input['region'] ?? null;
        $host = is_string($region) && trim($region) !== '' ? $this->hostOf($region) : $this->entryHost();
        return $this->completeSignIn('/v1/client/hosted/token', [
            'code' => $input['code'],
            'code_verifier' => $input['codeVerifier'],
            'redirect_uri' => $input['redirectUri'],
        ], $host);
    }

    /**
     * Call on the page a hosted page returns to, with its query (`$_GET`) and what you kept.
     * Returns `null` when there is no `code`; throws `invalid_state` (400) unless the returned
     * `state` equals `state` (compared in constant time, before anything is sent); otherwise
     * exchanges the code at `fox_region` and signs the user in.
     *
     * @param array<string, mixed> $query
     * @param array{state: string, codeVerifier: string, redirectUri: string} $kept
     * @return array{status: 'signed_in', user: User}|array{status: 'mfa_required'|'mfa_setup_required', mfaToken: string, factors?: list<string>}|null
     */
    public function handleHostedRedirect(array $query, array $kept): ?array
    {
        $code = is_string($query['code'] ?? null) ? $query['code'] : '';
        if ($code === '') {
            return null;
        }
        $returned = is_string($query['state'] ?? null) ? $query['state'] : null;
        $state = (string) ($kept['state'] ?? '');
        if ($state === '' || $returned === null || !hash_equals($state, $returned)) {
            throw new FoxLoginError(400, 'invalid_state', 'The sign-in did not start in this browser. Start again.');
        }
        $region = is_string($query['fox_region'] ?? null) ? $query['fox_region'] : null;
        return $this->exchangeHostedCode([
            'code' => $code,
            'codeVerifier' => $kept['codeVerifier'],
            'redirectUri' => $kept['redirectUri'],
            'region' => $region,
        ]);
    }

    /**
     * The URL of the hosted sign-out page for the current session, at the user's region; null
     * when nobody is signed in or the stored session has no id (stored before 0.10.0).
     *
     * @param array{redirectUri: string, state?: string, locale?: string} $input
     */
    public function hostedSignOutUrl(array $input): ?string
    {
        $sessionId = $this->session['session_id'] ?? null;
        if (!is_string($sessionId) || $sessionId === '') {
            return null;
        }
        $query = ['publishable_key' => $this->key, 'redirect_uri' => $input['redirectUri'], 'session_id' => $sessionId];
        if (($input['state'] ?? '') !== '') {
            $query['state'] = $input['state'];
        }
        if (($input['locale'] ?? '') !== '') {
            $query['locale'] = $input['locale'];
        }
        return $this->pageUrl($this->sessionHost() . '/hosted/sign-out?' . http_build_query($query, '', '&', PHP_QUERY_RFC3986));
    }

    /** Ends the session on the server and locally. */
    public function signOut(): void
    {
        $session = $this->session;
        $host = $this->sessionHost();
        $this->clear();
        if ($session !== null) {
            try {
                $this->post('/v1/client/sign_out', ['refresh_token' => $session['refresh_token']], $host);
            } catch (FoxLoginError $e) {
                // Already signed out locally; the server session expires on its own.
            }
        }
    }
}
