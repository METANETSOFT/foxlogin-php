<?php

declare(strict_types=1);

namespace FoxLogin\Server;

use FoxLogin\Application;
use FoxLogin\Discovery;
use FoxLogin\FoxLoginError;
use FoxLogin\HostPolicy;
use FoxLogin\Http\JsonClient;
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
     * @param array<string, mixed>|null $body
     * @return array<string, mixed>|null
     */
    private function call(string $method, string $path, ?array $body = null): ?array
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

    /**
     * Changes settings of an application; send only what changes. The body goes under the API's
     * names (`sign_in`, `mfa`, `passkeys`, `hosted` are merged key by key, the others replace the
     * stored value); `signIn` is accepted for `sign_in`.
     *
     * ```php
     * // Users may sign in with their username (needs the `username` user field on,
     * // else `400 username_field_off`).
     * $admin->updateApplication('app_…', ['sign_in' => ['username' => true]]);
     * ```
     *
     * @param array<string, mixed> $input
     */
    public function updateApplication(string $appId, array $input): Application
    {
        if (array_key_exists('signIn', $input)) {
            $input['sign_in'] = $input['signIn'];
            unset($input['signIn']);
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
     * invalid_token`.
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
        return [
            'valid' => true,
            'alg' => (string) ($data['alg'] ?? ''),
            'claims' => SessionClaims::fromArray(is_array($data['claims'] ?? null) ? $data['claims'] : []),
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
     * Creates a user. A label value is a string or a list of strings
     * (`['store' => 'kadikoy', 'roles' => ['owner', 'staff']]`).
     *
     * @param array{
     *   email: string,
     *   country: string,
     *   name?: string,
     *   labels?: array<string, string|list<string>>,
     *   password?: string,
     *   emailVerified?: bool
     * } $input
     */
    public function createUser(string $appId, array $input): User
    {
        $body = [
            'email' => $input['email'],
            'country' => $input['country'],
            'name' => $input['name'] ?? null,
            'labels' => $input['labels'] ?? [],
            'password' => $input['password'] ?? null,
            'email_verified' => $input['emailVerified'] ?? false,
        ];
        return User::fromArray($this->call('POST', '/applications/' . rawurlencode($appId) . '/users', $body) ?? []);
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
