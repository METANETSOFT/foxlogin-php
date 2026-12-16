<?php

declare(strict_types=1);

namespace FoxLogin\Server;

use FoxLogin\Application;
use FoxLogin\Discovery;
use FoxLogin\FoxLoginError;
use FoxLogin\HostPolicy;
use FoxLogin\Http\JsonClient;
use FoxLogin\Identifier;
use FoxLogin\Invitation;
use FoxLogin\SessionClaims;
use FoxLogin\SocialProvider;
use FoxLogin\User;
use GuzzleHttp\Client;
use GuzzleHttp\ClientInterface;

/**
 * Management API client for your backend (server only: never ship a secret key to a browser or
 * an app). `FoxLogin\FoxLoginAdmin` (a subclass) keeps working under its earlier name.
 *
 * Pass a secret key (`sk_live_…`) for one application, or an organization API key
 * (`fk_live_…`) for all applications. Creating applications needs an organization key.
 */
class FoxLoginServer
{
    /** The `baseUrl` option, or null: the discovery document's `management_api`. */
    private ?string $base;
    /** @internal Protected so tests and subclasses can inspect it; not part of the public API. */
    protected Discovery $discovery;
    private string $key;
    private JsonClient $http;

    /**
     * `secretKey` and `apiKey` are the same option; `secretKey` wins when both are set.
     *
     * @param array{apiKey?: string, secretKey?: string, baseUrl?: string, discoveryUrl?: string, allowedHosts?: array<int, string>, httpClient?: ClientInterface} $options
     *   `baseUrl` pins the Management API host (the discovery document's `management_api`
     *   otherwise) and is where the document is read from; `discoveryUrl` reads it from another
     *   address (default `https://api.foxlogin.app`); `allowedHosts` lets it name hosts outside
     *   foxlogin.app. Without `baseUrl` and `discoveryUrl`, the `FOXLOGIN_BASE_URL` environment
     *   variable (e.g. `https://api-staging.foxlogin.app`) is used as `baseUrl`.
     * @throws FoxLoginError `invalid_api_key` when the key starts with neither `sk_` nor `fk_`.
     */
    public function __construct(array $options)
    {
        $apiKey = $options['secretKey'] ?? $options['apiKey'] ?? '';
        if (!is_string($apiKey) || !(str_starts_with($apiKey, 'sk_') || str_starts_with($apiKey, 'fk_'))) {
            throw new FoxLoginError(
                0,
                'invalid_api_key',
                'Use a secret key (sk_live_…) or an organization API key (fk_live_…).'
            );
        }
        $this->key = $apiKey;
        $this->base = isset($options['baseUrl']) && $options['baseUrl'] !== '' ? rtrim($options['baseUrl'], '/') : null;
        // Explicit options win; then FOXLOGIN_BASE_URL; then the built-in host.
        $env = $this->base === null && (!isset($options['discoveryUrl']) || $options['discoveryUrl'] === '') ? Discovery::envBaseUrl() : null;
        $this->base ??= $env;
        $guzzle = $options['httpClient'] ?? new Client();
        $this->http = new JsonClient($guzzle);
        $this->discovery = Discovery::shared(
            $options['discoveryUrl'] ?? $this->base ?? Discovery::DEFAULT_BASE_URL,
            new HostPolicy([$options['baseUrl'] ?? null, $options['discoveryUrl'] ?? null, $env], $options['allowedHosts'] ?? []),
            $guzzle
        );
    }

    /**
     * @param array<string, mixed>|\stdClass|null $body
     * @return array<string, mixed>|null
     */
    private function call(string $method, string $path, array|\stdClass|null $body = null): ?array
    {
        $doc = $this->discovery->get();
        [$method, $full] = Discovery::resolve($doc, $method, '/v1' . $path);
        return $this->http->request(
            $method,
            $this->host($doc) . $full,
            ['Authorization' => 'Bearer ' . $this->key],
            $body
        );
    }

    /** @param array<string, mixed> $doc */
    private function host(array $doc): string
    {
        return $this->base ?? $doc['management_api'];
    }

    /**
     * The discovery document in use (see `FoxLogin::getDiscovery()`).
     *
     * @return array<string, mixed>
     */
    public function getDiscovery(): array
    {
        return $this->discovery->get();
    }

    /**
     * Sends any Management API operation of the discovery document by its name (`operationId`
     * in the API reference), also one newer than this package, with the key as Bearer.
     * `{name}` placeholders of its path come from `params` (URL-encoded). An end-user operation
     * throws `wrong_server`.
     *
     * ```php
     * $admin->request('users.sessions.revoke_all', ['params' => ['app_id' => 'app_…', 'user_id' => 'usr_…']]);
     * ```
     *
     * @param array{params?: array<string, scalar|null>, query?: array<string, mixed>, body?: array<string, mixed>|null} $options
     * @return array<string, mixed>|null
     */
    public function request(string $operation, array $options = []): ?array
    {
        $doc = $this->discovery->get();
        $op = Discovery::operation($doc, $operation);
        if ($op['server'] !== 'management') {
            throw new FoxLoginError(0, 'wrong_server', "\"{$operation}\" is not a Management API operation (server \"{$op['server']}\").", false, null, null, ['server' => $op['server']]);
        }
        return $this->http->request(
            $op['method'],
            $this->host($doc) . Discovery::fillPath($op, $options['params'] ?? [], $options['query'] ?? []),
            ['Authorization' => 'Bearer ' . $this->key],
            $options['body'] ?? null,
            false
        );
    }

    /**
     * @param array{
     *   name: string,
     *   region: string,
     *   sector?: string,
     *   userCountries?: array<int, string>,
     *   countryRestriction?: array{mode: string, countries: array<int, string>},
     *   tokenAlg?: 'EdDSA'|'ML-DSA-44',
     *   token_alg?: 'EdDSA'|'ML-DSA-44'
     * } $input `tokenAlg` (or `token_alg`, its API name) is the algorithm the application signs
     *   its session tokens with: `EdDSA` (the default) or `ML-DSA-44`. Sent only when given.
     */
    public function createApplication(array $input): Application
    {
        $body = [
            'name' => $input['name'],
            'region' => $input['region'],
            'sector' => $input['sector'] ?? null,
            'user_countries' => $input['userCountries'] ?? [],
        ];
        if (isset($input['countryRestriction'])) {
            $body['country_restriction'] = $input['countryRestriction'];
        }
        $tokenAlg = $input['tokenAlg'] ?? $input['token_alg'] ?? null;
        if ($tokenAlg !== null) {
            $body['token_alg'] = $tokenAlg;
        }
        return Application::fromArray($this->call('POST', '/applications', $body) ?? []);
    }

    /** camelCase keys `updateApplication()` accepts for the API's snake_case names. */
    private const UPDATE_ALIASES = [
        'signIn' => 'sign_in',
        'tokenAlg' => 'token_alg',
        'userFields' => 'user_fields',
        'blockDisposableEmail' => 'block_disposable_email',
        'passwordReset' => 'password_reset',
        'signInRedirects' => 'sign_in_redirects',
        'signUp' => 'sign_up',
        'redirectUrls' => 'redirect_urls',
        'allowedOrigins' => 'allowed_origins',
        'countryRestriction' => 'country_restriction',
    ];

    /**
     * Changes settings of an application; send only what changes. The body goes under the API's
     * names; objects such as `sign_in`, `password`, `lockout`, `session`, `mfa`, `captcha`,
     * `passkeys` and `hosted` are merged key by key, lists replace the stored value. The
     * camelCase spellings (`signIn`, `blockDisposableEmail`, `allowedOrigins`, …) are accepted
     * too.
     *
     * Security settings: `password` (`min_length`, `require_digit`, `require_mixed_case`,
     * `require_symbol`, `leaked_check`), `lockout` (`enabled`, `max_attempts`,
     * `window_minutes`, `lock_minutes`), `session` (`lifetime_minutes`, `idle_timeout_minutes`;
     * `null` turns the idle timeout off), `block_disposable_email`, and `allowed_origins` (the
     * browser origins that may use the publishable key, at most 20; replaces the list, `[]`
     * allows every origin).
     *
     * ```php
     * // Users may sign in with their username (needs the `username` user field on,
     * // else `400 username_field_off`).
     * $admin->updateApplication('app_…', ['sign_in' => ['username' => true]]);
     * $admin->updateApplication('app_…', [
     *     'lockout' => ['enabled' => true, 'max_attempts' => 5],
     *     'block_disposable_email' => true,
     *     'allowed_origins' => ['https://shop.example'],
     * ]);
     * ```
     *
     * @param array{
     *     name?: string, description?: string, region?: string, sector?: string|null,
     *     token_alg?: string, user_fields?: array<string, mixed>, identifiers?: array<string, mixed>,
     *     sign_in?: array<string, mixed>, password?: array<string, mixed>, lockout?: array<string, mixed>,
     *     session?: array<string, mixed>, block_disposable_email?: bool, password_reset?: array<string, mixed>,
     *     sign_in_redirects?: array<string, mixed>, sign_up?: array<string, mixed>, mfa?: array<string, mixed>,
     *     redirect_urls?: list<string>, allowed_origins?: list<string>, sms?: array<string, mixed>,
     *     hosted?: array<string, mixed>, country_restriction?: array<string, mixed>,
     *     providers?: array<string, mixed>, captcha?: array<string, mixed>, passkeys?: array<string, mixed>,
     *     ...
     * } $input
     */
    public function updateApplication(string $appId, array $input): Application
    {
        foreach (self::UPDATE_ALIASES as $alias => $name) {
            if (array_key_exists($alias, $input)) {
                $input[$name] = $input[$alias];
                unset($input[$alias]);
            }
        }
        return Application::fromArray($this->call('PATCH', '/applications/' . rawurlencode($appId), $input) ?? []);
    }

    /**
     * Has Fox Login check a session token of the application (`POST …/tokens/verify`).
     *
     * **Server only.** Never call it from a browser or an app: a request carrying `Origin` or
     * `Sec-Fetch-Site` is refused with `403 secret_key_in_browser`, and the key must not be
     * there anyway. Local `TokenVerifier::verifyToken()` stays the default and is faster; this
     * is the fallback for tokens PHP cannot verify locally (ML-DSA-44, which PHP has no
     * maintained implementation of). Needs the `users:read` scope. Like local verification it
     * does not check whether the session was revoked. An invalid token throws `401
     * invalid_token`; a restricted token of a sign-in that still has requirements (`req`)
     * throws `403 requirements_pending`.
     *
     * ```php
     * $r = $admin->verifyToken('app_…', $accessToken);
     * $r['claims']->sub; // usr_eu_…
     * ```
     *
     * @return array{valid: true, alg: string, claims: SessionClaims}
     */
    public function verifyToken(string $appId, string $token): array
    {
        $data = $this->call('POST', self::app($appId, '/tokens/verify'), ['token' => $token]) ?? [];
        $claims = SessionClaims::fromArray(is_array($data['claims'] ?? null) ? $data['claims'] : []);
        if ($claims->hasRequirements()) {
            // Fox Login refuses these itself; never treat one as signed in either way.
            throw TokenVerifier::requirementsPending($claims->req);
        }
        return [
            'valid' => true,
            'alg' => (string) ($data['alg'] ?? ''),
            'claims' => $claims,
        ];
    }

    /**
     * For an organization an AI agent opened over the MCP server: a new link a person opens to
     * claim it. Organization API key (`fk_live_…`) only. `409 already_claimed`,
     * `404 not_agent_account`.
     */
    public function createClaimLink(): string
    {
        $data = $this->call('POST', '/claim-link', []) ?? [];
        return (string) ($data['claim_url'] ?? '');
    }

    /**
     * @return array<int, Application>
     */
    public function listApplications(): array
    {
        $data = $this->call('GET', '/applications') ?? [];
        $items = is_array($data['data'] ?? null) ? $data['data'] : [];
        return array_map(static fn (array $item): Application => Application::fromArray($item), $items);
    }

    public function getApplication(string $appId): Application
    {
        return Application::fromArray($this->call('GET', '/applications/' . rawurlencode($appId)) ?? []);
    }

    /**
     * Creates a user with at least one identifier: `email`, `phone` (international format)
     * and/or `username`. `emailVerified` / `phoneVerified` mark the given values verified. A
     * label value is a string or a list of strings
     * (`['store' => 'kadikoy', 'roles' => ['owner', 'staff']]`). No identifier throws
     * `missing_identifier` (status 0) before anything is sent; `409 identifier_taken` (or
     * `email_exists`) when a value belongs to another user.
     *
     * @param array{
     *   email?: string,
     *   phone?: string,
     *   username?: string,
     *   country: string,
     *   name?: string,
     *   labels?: array<string, string|list<string>>,
     *   password?: string,
     *   emailVerified?: bool,
     *   phoneVerified?: bool,
     *   profile?: array<string, mixed>
     * } $input
     */
    public function createUser(string $appId, array $input): User
    {
        $body = [];
        foreach (['email', 'phone', 'username'] as $kind) {
            if (is_string($input[$kind] ?? null) && trim($input[$kind]) !== '') {
                $body[$kind] = trim($input[$kind]);
            }
        }
        if ($body === []) {
            throw new FoxLoginError(0, FoxLoginError::MISSING_IDENTIFIER, 'Give an email, a phone or a username.', false, null, null, ['field' => 'identifier']);
        }
        $body += [
            'country' => $input['country'],
            'name' => $input['name'] ?? null,
            'labels' => $input['labels'] ?? [],
            'password' => $input['password'] ?? null,
        ];
        if (isset($body['email'])) {
            $body['email_verified'] = $input['emailVerified'] ?? false;
        }
        if (isset($body['phone'])) {
            $body['phone_verified'] = $input['phoneVerified'] ?? false;
        }
        if (isset($input['profile'])) {
            $body['profile'] = $input['profile'];
        }
        return User::fromArray($this->call('POST', '/applications/' . rawurlencode($appId) . '/users', $body) ?? []);
    }

    /**
     * Changes a user's `name` and `profile` values (the application's user fields, checked like
     * at sign-up; `null` or `''` removes one). Send only what changes. Identifiers (email,
     * phone, username, their verified state) are not changed here: the server answers
     * `409 identifier_change_required`; use `addUserIdentifier()`, `updateUserIdentifier()`,
     * `deleteUserIdentifier()`, which change them directly (no codes, no second factor).
     *
     * @param array{name?: ?string, profile?: array<string, mixed>} $input
     */
    public function updateUser(string $appId, string $userId, array $input): User
    {
        $body = [];
        if (array_key_exists('name', $input)) {
            $body['name'] = $input['name'];
        }
        if (array_key_exists('profile', $input)) {
            $body['profile'] = $input['profile'];
        }
        return User::fromArray($this->call('PATCH', self::app($appId, '/users/' . rawurlencode($userId)), $body) ?? []);
    }

    /**
     * Users of an application from every region, newest first. Filters (all optional): `q`
     * (part of an email or name, or a user id), `email`, `status`, `label` (`key:value`),
     * `region`, `country`, `mfa`, `emailVerified`, `phoneVerified` (bools: `false` finds users
     * whose primary value is not verified), `activeSince`, `createdSince`, `limit`, `cursor`,
     * `count`. `nextCursor` pages on; `partial` is true when a region did not answer.
     *
     * @param array{q?: string, email?: string, status?: string, label?: string, region?: string, country?: string, mfa?: bool, emailVerified?: bool, phoneVerified?: bool, activeSince?: string, createdSince?: string, limit?: int, cursor?: string, count?: bool} $filters
     * @return array{data: list<User>, nextCursor: ?string, hasMore: bool, partial: bool, total: ?int}
     */
    public function listUsers(string $appId, array $filters = []): array
    {
        $map = [
            'q' => 'q', 'email' => 'email', 'status' => 'status', 'label' => 'label', 'region' => 'region',
            'country' => 'country', 'mfa' => 'mfa', 'emailVerified' => 'email_verified',
            'phoneVerified' => 'phone_verified', 'activeSince' => 'active_since',
            'createdSince' => 'created_since', 'limit' => 'limit', 'cursor' => 'cursor', 'count' => 'count',
        ];
        $query = [];
        foreach ($map as $in => $wire) {
            if (!array_key_exists($in, $filters) || $filters[$in] === null || $filters[$in] === '') {
                continue;
            }
            $v = $filters[$in];
            $query[$wire] = is_bool($v) ? ($v ? 'true' : 'false') : (string) $v;
        }
        $path = self::app($appId, '/users') . ($query !== [] ? '?' . http_build_query($query, '', '&', PHP_QUERY_RFC3986) : '');
        $r = $this->call('GET', $path) ?? [];
        $data = is_array($r['data'] ?? null) ? $r['data'] : [];
        return [
            'data' => array_values(array_map(static fn (array $u): User => User::fromArray($u), array_filter($data, 'is_array'))),
            'nextCursor' => is_string($r['next_cursor'] ?? null) && $r['next_cursor'] !== '' ? $r['next_cursor'] : null,
            'hasMore' => ($r['has_more'] ?? false) === true,
            'partial' => ($r['partial'] ?? false) === true,
            'total' => is_int($r['total'] ?? null) ? $r['total'] : null,
        ];
    }

    /**
     * Replaces a user's labels (the next session token carries them) and returns them as
     * stored. Users do not choose labels themselves: when your app lets them pick one, show the
     * choices in your frontend and call this from your backend.
     *
     * @param array<string, string|list<string>> $labels
     * @return array<string, string|list<string>>
     */
    public function setLabels(string $appId, string $userId, array $labels): array
    {
        $r = $this->call('PUT', self::app($appId, '/users/' . rawurlencode($userId) . '/labels'), $labels === [] ? new \stdClass() : $labels);
        return is_array($r) ? $r : [];
    }

    /**
     * A user's identifiers (emails, phones, usernames) with their verified state, primary flag,
     * source and state.
     *
     * @return list<Identifier>
     */
    public function listUserIdentifiers(string $appId, string $userId): array
    {
        $r = $this->call('GET', self::identifiers($appId, $userId)) ?? [];
        return Identifier::listFrom($r['identifiers'] ?? $r['data'] ?? null);
    }

    /**
     * Adds an identifier (`kind` `email`, `phone` or `username`, and `value`) to a user. An
     * owner-set value starts unverified (`source: owner`); the user's existing channels are
     * told first. A dashboard Support member's key gets `status: approval_requested` (with the
     * `request`) in place of the change.
     *
     * @param array{kind: 'email'|'phone'|'username', value: string, primary?: bool} $input
     * @return array{status: 'applied', identifier: ?Identifier, identifiers: list<Identifier>, user: ?User}|array{status: 'approval_requested', request: array<string, mixed>}
     */
    public function addUserIdentifier(string $appId, string $userId, array $input): array
    {
        $body = ['kind' => $input['kind'], 'value' => $input['value']];
        if (isset($input['primary'])) {
            $body['primary'] = (bool) $input['primary'];
        }
        return self::identifierResult($this->call('POST', self::identifiers($appId, $userId), $body));
    }

    /**
     * Changes one identifier of a user (e.g. `['value' => 'new@example.com']` or
     * `['primary' => true]`). May answer `approval_requested` (see `addUserIdentifier()`).
     *
     * @param array{value?: string, primary?: bool} $input
     * @return array{status: 'applied', identifier: ?Identifier, identifiers: list<Identifier>, user: ?User}|array{status: 'approval_requested', request: array<string, mixed>}
     */
    public function updateUserIdentifier(string $appId, string $userId, string $identifierId, array $input): array
    {
        $body = [];
        if (isset($input['value'])) {
            $body['value'] = $input['value'];
        }
        if (isset($input['primary'])) {
            $body['primary'] = (bool) $input['primary'];
        }
        return self::identifierResult($this->call('PATCH', self::identifiers($appId, $userId) . '/' . rawurlencode($identifierId), $body));
    }

    /**
     * Removes one identifier of a user. `409 last_identifier` / `required_identifier` when it
     * cannot go. May answer `approval_requested` (see `addUserIdentifier()`).
     *
     * @return array{status: 'applied', identifier: ?Identifier, identifiers: list<Identifier>, user: ?User}|array{status: 'approval_requested', request: array<string, mixed>}
     */
    public function deleteUserIdentifier(string $appId, string $userId, string $identifierId): array
    {
        return self::identifierResult($this->call('DELETE', self::identifiers($appId, $userId) . '/' . rawurlencode($identifierId)));
    }

    /**
     * Unfreezes a user's identifiers after a dispute. May answer `approval_requested`.
     *
     * @return array{status: 'applied', identifier: ?Identifier, identifiers: list<Identifier>, user: ?User}|array{status: 'approval_requested', request: array<string, mixed>}
     */
    public function unfreezeUser(string $appId, string $userId): array
    {
        return self::identifierResult($this->call('POST', self::app($appId, '/users/' . rawurlencode($userId) . '/unfreeze'), []));
    }

    /**
     * Checks a link token your backend received (a magic link, password reset, verification,
     * invitation or dispute link): whether it still points at the same user and value.
     * `expectEmail` / `expectUserId` must match too. Secret key only. A link whose value changed
     * (or whose user is gone) throws `410 link_stale`.
     *
     * ```php
     * $r = $server->verifyLink($token, ['expectUserId' => 'usr_eu_…']);
     * ```
     *
     * @param array{expectEmail?: string, expectUserId?: string} $options
     * @return array{valid: bool, userId: ?string, identifier: ?string}
     */
    public function verifyLink(string $token, array $options = []): array
    {
        $body = ['token' => $token];
        if (($options['expectEmail'] ?? '') !== '') {
            $body['expect_email'] = $options['expectEmail'];
        }
        if (($options['expectUserId'] ?? '') !== '') {
            $body['expect_user_id'] = $options['expectUserId'];
        }
        $r = $this->call('POST', '/links/verify', $body) ?? [];
        return [
            'valid' => ($r['valid'] ?? false) === true,
            'userId' => is_string($r['user_id'] ?? null) ? $r['user_id'] : null,
            'identifier' => is_string($r['identifier'] ?? null) ? $r['identifier'] : null,
        ];
    }

    private static function identifiers(string $appId, string $userId): string
    {
        return self::app($appId, '/users/' . rawurlencode($userId) . '/identifiers');
    }

    /**
     * @param array<string, mixed>|null $r
     * @return array{status: 'applied', identifier: ?Identifier, identifiers: list<Identifier>, user: ?User}|array{status: 'approval_requested', request: array<string, mixed>}
     */
    private static function identifierResult(?array $r): array
    {
        if (($r['status'] ?? null) === 'approval_requested') {
            return ['status' => 'approval_requested', 'request' => is_array($r['request'] ?? null) ? $r['request'] : []];
        }
        $identifier = null;
        if (is_array($r['identifier'] ?? null)) {
            $identifier = Identifier::fromArray($r['identifier']);
        } elseif (is_array($r) && isset($r['kind'], $r['id'])) {
            $identifier = Identifier::fromArray($r);
        }
        return [
            'status' => 'applied',
            'identifier' => $identifier,
            'identifiers' => Identifier::listFrom($r['identifiers'] ?? null),
            'user' => is_array($r['user'] ?? null) && isset($r['user']['id']) ? User::fromArray($r['user']) : null,
        ];
    }

    public function getUser(string $appId, string $userId): User
    {
        $path = '/applications/' . rawurlencode($appId) . '/users/' . rawurlencode($userId);
        return User::fromArray($this->call('GET', $path) ?? []);
    }

    private static function app(string $appId, string $rest): string
    {
        return '/applications/' . rawurlencode($appId) . $rest;
    }

    /**
     * Several users of an application at once (up to 100 ids, across regions). `notFound` lists
     * ids no region has; when a region could not be asked, its users are missing,
     * `regionsUnavailable` names it and `partial` is true.
     *
     * @param list<string> $ids
     * @return array{data: list<User>, notFound: list<string>, regionsUnavailable: list<string>, partial: bool}
     */
    public function batchUsers(string $appId, array $ids): array
    {
        $r = $this->call('POST', self::app($appId, '/users/batch'), ['ids' => array_values($ids)]) ?? [];
        $data = is_array($r['data'] ?? null) ? $r['data'] : [];
        return [
            'data' => array_values(array_map(static fn (array $u): User => User::fromArray($u), array_filter($data, 'is_array'))),
            'notFound' => self::strings($r['not_found'] ?? null),
            'regionsUnavailable' => self::strings($r['regions_unavailable'] ?? null),
            'partial' => ($r['partial'] ?? false) === true,
        ];
    }

    /**
     * A user's passkeys.
     *
     * @return list<array{id: string, name: string, backedUp: bool, createdAt: ?string, lastUsedAt: ?string}>
     */
    public function listUserPasskeys(string $appId, string $userId): array
    {
        $r = $this->call('GET', self::app($appId, '/users/' . rawurlencode($userId) . '/passkeys')) ?? [];
        $items = is_array($r['data'] ?? null) ? $r['data'] : [];
        $out = [];
        foreach ($items as $p) {
            if (is_array($p)) {
                $out[] = [
                    'id' => (string) ($p['id'] ?? ''),
                    'name' => (string) ($p['name'] ?? ''),
                    'backedUp' => ($p['backed_up'] ?? false) === true,
                    'createdAt' => is_string($p['created_at'] ?? null) ? $p['created_at'] : null,
                    'lastUsedAt' => is_string($p['last_used_at'] ?? null) ? $p['last_used_at'] : null,
                ];
            }
        }
        return $out;
    }

    /** Removes one of a user's passkeys. */
    public function deleteUserPasskey(string $appId, string $userId, string $passkeyId): void
    {
        $this->call('DELETE', self::app($appId, '/users/' . rawurlencode($userId) . '/passkeys/' . rawurlencode($passkeyId)));
    }

    /**
     * @param array<string, mixed> $input
     * @return array<string, mixed>
     */
    private static function invitationOptions(array $input): array
    {
        $body = [];
        $map = ['labels' => 'labels', 'redirectUrl' => 'redirect_url', 'expiresInDays' => 'expires_in_days', 'inviterName' => 'inviter_name'];
        foreach ($map as $in => $wire) {
            if (isset($input[$in])) {
                $body[$wire] = $input[$in];
            }
        }
        return $body;
    }

    /**
     * Invites one person: Fox Login emails them a link (`fit_…` token) to your page, where
     * `FoxLogin::acceptInvitation()` creates the account. `409 invitation_exists` or
     * `email_exists` when the address is already invited or has an account.
     *
     * @param array{email: string, country: string, name?: string, profile?: array<string, mixed>, labels?: array<string, string|list<string>>, redirectUrl?: string, expiresInDays?: int, inviterName?: string} $input
     */
    public function createInvitation(string $appId, array $input): Invitation
    {
        $body = ['email' => $input['email'], 'country' => $input['country']];
        if (isset($input['name'])) {
            $body['name'] = $input['name'];
        }
        if (isset($input['profile'])) {
            $body['profile'] = $input['profile'];
        }
        $body += self::invitationOptions($input);
        return Invitation::fromArray($this->call('POST', self::app($appId, '/invitations'), $body) ?? []);
    }

    /**
     * Invites many people with the same country and options. Each address gets its own result
     * (`status` `created` with `invitation`, or an `error`); `created` and `failed` count them.
     *
     * @param array{emails: list<string>, country: string, labels?: array<string, string|list<string>>, redirectUrl?: string, expiresInDays?: int, inviterName?: string} $input
     * @return array{data: list<array{email: string, status: string, invitation: ?Invitation, error: ?array{code: string, message: string, details: array<string, mixed>}}>, created: int, failed: int}
     */
    public function bulkInvitations(string $appId, array $input): array
    {
        $body = ['emails' => array_values($input['emails']), 'country' => $input['country']] + self::invitationOptions($input);
        $r = $this->call('POST', self::app($appId, '/invitations/bulk'), $body) ?? [];
        $items = [];
        foreach (is_array($r['data'] ?? null) ? $r['data'] : [] as $item) {
            if (!is_array($item)) {
                continue;
            }
            $error = is_array($item['error'] ?? null) ? $item['error'] : null;
            $items[] = [
                'email' => (string) ($item['email'] ?? ''),
                'status' => (string) ($item['status'] ?? ''),
                'invitation' => is_array($item['invitation'] ?? null) ? Invitation::fromArray($item['invitation']) : null,
                'error' => $error === null ? null : [
                    'code' => (string) ($error['code'] ?? ''),
                    'message' => (string) ($error['message'] ?? ''),
                    'details' => is_array($error['details'] ?? null) ? $error['details'] : [],
                ],
            ];
        }
        return ['data' => $items, 'created' => (int) ($r['created'] ?? 0), 'failed' => (int) ($r['failed'] ?? 0)];
    }

    /**
     * Invitations of an application, newest first, filtered by `status` (`pending`, `accepted`,
     * `revoked`, `expired`) and `email`; `nextCursor` pages on.
     *
     * @param array{status?: string, email?: string, limit?: int, cursor?: string} $filters
     * @return array{data: list<Invitation>, nextCursor: ?string, partial: bool, regionsUnavailable: list<string>, counts: array<string, int>}
     */
    public function listInvitations(string $appId, array $filters = []): array
    {
        $query = [];
        foreach (['status', 'email', 'limit', 'cursor'] as $k) {
            if (isset($filters[$k]) && $filters[$k] !== '') {
                $query[$k] = (string) $filters[$k];
            }
        }
        $path = self::app($appId, '/invitations') . ($query !== [] ? '?' . http_build_query($query, '', '&', PHP_QUERY_RFC3986) : '');
        $r = $this->call('GET', $path) ?? [];
        $data = is_array($r['data'] ?? null) ? $r['data'] : [];
        $counts = [];
        foreach (is_array($r['counts'] ?? null) ? $r['counts'] : [] as $k => $v) {
            $counts[(string) $k] = (int) $v;
        }
        return [
            'data' => array_values(array_map(static fn (array $i): Invitation => Invitation::fromArray($i), array_filter($data, 'is_array'))),
            'nextCursor' => is_string($r['next_cursor'] ?? null) && $r['next_cursor'] !== '' ? $r['next_cursor'] : null,
            'partial' => ($r['partial'] ?? false) === true,
            'regionsUnavailable' => self::strings($r['regions_unavailable'] ?? null),
            'counts' => $counts,
        ];
    }

    public function getInvitation(string $appId, string $invitationId): Invitation
    {
        return Invitation::fromArray($this->call('GET', self::app($appId, '/invitations/' . rawurlencode($invitationId))) ?? []);
    }

    /** Revokes a pending invitation: its link stops working. */
    public function revokeInvitation(string $appId, string $invitationId): Invitation
    {
        return Invitation::fromArray($this->call('POST', self::app($appId, '/invitations/' . rawurlencode($invitationId) . '/revoke')) ?? []);
    }

    /** Emails a pending invitation again. */
    public function resendInvitation(string $appId, string $invitationId): Invitation
    {
        return Invitation::fromArray($this->call('POST', self::app($appId, '/invitations/' . rawurlencode($invitationId) . '/resend')) ?? []);
    }

    /**
     * The application's social sign-in providers (`google`, `microsoft`, `github`, `apple`).
     * Secrets are never returned; `secretSet` says whether one is stored.
     *
     * @return list<SocialProvider>
     */
    public function listProviders(string $appId): array
    {
        $r = $this->call('GET', self::app($appId, '/providers')) ?? [];
        $data = is_array($r['data'] ?? null) ? $r['data'] : [];
        return array_values(array_map(static fn (array $p): SocialProvider => SocialProvider::fromArray($p), array_filter($data, 'is_array')));
    }

    public function getProvider(string $appId, string $provider): SocialProvider
    {
        return SocialProvider::fromArray($this->call('GET', self::app($appId, '/providers/' . rawurlencode($provider))) ?? []);
    }

    /**
     * Turns a provider on or off and sets its mode (`platform` uses Fox Login's own app, Google
     * only; `custom` the application's own client) and credentials. Only the keys you pass are sent. Credentials: `clientId`,
     * `clientSecret`, and for Apple `servicesId`, `teamId`, `keyId`, `privateKey`. Read secrets
     * from the environment, e.g. `getenv('GITHUB_CLIENT_SECRET')`; never hard-code them.
     *
     * @param array{enabled?: bool, mode?: string, credentials?: array{clientId?: string, clientSecret?: string, servicesId?: string, teamId?: string, keyId?: string, privateKey?: string}} $input
     */
    public function updateProvider(string $appId, string $provider, array $input): SocialProvider
    {
        $body = [];
        if (isset($input['enabled'])) {
            $body['enabled'] = (bool) $input['enabled'];
        }
        if (isset($input['mode'])) {
            $body['mode'] = $input['mode'];
        }
        if (isset($input['credentials']) && is_array($input['credentials'])) {
            $map = [
                'clientId' => 'client_id', 'clientSecret' => 'client_secret', 'servicesId' => 'services_id',
                'teamId' => 'team_id', 'keyId' => 'key_id', 'privateKey' => 'private_key',
            ];
            $credentials = [];
            foreach ($map as $in => $wire) {
                if (isset($input['credentials'][$in])) {
                    $credentials[$wire] = (string) $input['credentials'][$in];
                }
            }
            $body['credentials'] = $credentials;
        }
        return SocialProvider::fromArray($this->call('PUT', self::app($appId, '/providers/' . rawurlencode($provider)), $body) ?? []);
    }

    /**
     * @return list<string>
     */
    private static function strings(mixed $value): array
    {
        return is_array($value) ? array_values(array_map('strval', array_filter($value, 'is_string'))) : [];
    }
}
