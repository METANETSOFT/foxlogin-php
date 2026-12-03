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
 */
final class FoxLogin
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

    public readonly string $baseUrl;
    private string $key;
    private SessionStorage $storage;
    private JsonClient $http;
    private string $storageKey;

    /** @var array{user: User, refresh_token: string, access_token: string, expires_at: int}|null */
    private ?array $session = null;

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
     *   storage?: SessionStorage,
     *   httpClient?: ClientInterface
     * } $options
     */
    public function __construct(array $options)
    {
        if (!isset($options['publishableKey']) || !is_string($options['publishableKey'])) {
            throw new \InvalidArgumentException('publishableKey is required.');
        }

        $this->key = $options['publishableKey'];
        $base = $options['baseUrl'] ?? ('https://' . self::regionFromPublishableKey($this->key) . '.auth.foxlogin.app');
        $this->baseUrl = rtrim($base, '/');
        $this->storage = $options['storage'] ?? new MemoryStorage();
        $this->http = new JsonClient($options['httpClient'] ?? new Client());
        $this->storageKey = 'foxlogin:' . substr($this->key, 0, 24);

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
            'user' => User::fromArray($decoded['user']),
            'refresh_token' => (string) $decoded['refresh_token'],
            'access_token' => (string) $decoded['access_token'],
            'expires_at' => (int) $decoded['expires_at'],
        ];
    }

    /**
     * @param array<string, mixed> $body
     * @return array<string, mixed>|null
     */
    private function post(string $path, array $body): ?array
    {
        return $this->http->request(
            'POST',
            $this->baseUrl . $path,
            ['X-Fox-Publishable-Key' => $this->key],
            $body
        );
    }

    private function save(User $user, TokenPair $tokens): void
    {
        $this->session = [
            'user' => $user,
            'refresh_token' => $tokens->refreshToken,
            'access_token' => $tokens->accessToken,
            'expires_at' => (int) (microtime(true) * 1000) + $tokens->expiresIn * 1000,
        ];
        $this->storage->set($this->storageKey, json_encode([
            'user' => $user->toArray(),
            'refresh_token' => $tokens->refreshToken,
            'access_token' => $tokens->accessToken,
            'expires_at' => $this->session['expires_at'],
        ], JSON_THROW_ON_ERROR));
        $this->emit();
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
     * Called on sign-in, refresh and sign-out. Returns an unsubscribe closure.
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
     * providers and the user fields the sign-up form should show (off / optional / required).
     */
    public function getAppConfig(): AppConfig
    {
        $data = $this->http->request(
            'GET',
            $this->baseUrl . '/v1/client/app',
            ['X-Fox-Publishable-Key' => $this->key]
        ) ?? [];
        return AppConfig::fromArray($data);
    }

    /**
     * Always resolves to `['status' => 'verification_sent']`, also when the address already has
     * an account. `profile` holds the values of the application's user fields (see
     * `getAppConfig()`).
     *
     * @param array{email: string, password: string, country: string, name?: string, profile?: array<string, mixed>} $input
     * @return array{status: string}
     */
    public function signUp(array $input): array
    {
        /** @var array{status: string} $result */
        $result = $this->post('/v1/client/sign_up', $input) ?? [];
        return $result;
    }

    /**
     * Posts a sign-in-shaped request and returns either the signed-in user (stored) or a
     * second-factor challenge (nothing stored).
     *
     * @param array<string, mixed> $body
     * @return array{status: 'signed_in', user: User}|array{status: 'mfa_required', mfaToken: string}
     */
    private function completeSignIn(string $path, array $body): array
    {
        $data = $this->post($path, $body) ?? [];
        if (($data['status'] ?? null) === 'mfa_required') {
            return ['status' => 'mfa_required', 'mfaToken' => (string) $data['mfa_token']];
        }
        $session = Session::fromArray($data);
        $this->save($session->user, $session->tokens);
        return ['status' => 'signed_in', 'user' => $session->user];
    }

    /**
     * @param array{email: string, code: string} $input
     * @return array{status: 'signed_in', user: User}|array{status: 'mfa_required', mfaToken: string}
     */
    public function verifySignUp(array $input): array
    {
        return $this->completeSignIn('/v1/client/sign_up/verify', $input);
    }

    /**
     * @param array{email: string, password: string} $input
     * @return array{status: 'signed_in', user: User}|array{status: 'mfa_required', mfaToken: string}
     */
    public function signIn(array $input): array
    {
        return $this->completeSignIn('/v1/client/sign_in', $input);
    }

    /**
     * Second step when a sign-in-shaped call returned `mfa_required`: a TOTP or recovery code.
     * Stores the session.
     *
     * @param array{mfaToken: string, code: string} $input
     */
    public function verifyMfa(array $input): User
    {
        $data = $this->post('/v1/client/sign_in/mfa', [
            'mfa_token' => $input['mfaToken'],
            'code' => $input['code'],
        ]) ?? [];
        $session = Session::fromArray($data);
        $this->save($session->user, $session->tokens);
        return $session->user;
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
        $result = $this->post('/v1/client/sign_in/email_code', $input) ?? [];
        return $result;
    }

    /**
     * Signs in with the emailed code (passwordless).
     *
     * @param array{email: string, code: string} $input
     * @return array{status: 'signed_in', user: User}|array{status: 'mfa_required', mfaToken: string}
     */
    public function signInWithCode(array $input): array
    {
        return $this->completeSignIn('/v1/client/sign_in/email_code/verify', $input);
    }

    /**
     * Emails a password reset code. Always resolves to `['status' => 'code_sent']`.
     *
     * @param array{email: string} $input
     * @return array{status: string}
     */
    public function startPasswordReset(array $input): array
    {
        /** @var array{status: string} $result */
        $result = $this->post('/v1/client/password_reset', $input) ?? [];
        return $result;
    }

    /**
     * Sets the new password with the emailed code, ends all other sessions and signs in.
     *
     * @param array{email: string, code: string, password: string} $input
     * @return array{status: 'signed_in', user: User}|array{status: 'mfa_required', mfaToken: string}
     */
    public function confirmPasswordReset(array $input): array
    {
        return $this->completeSignIn('/v1/client/password_reset/confirm', $input);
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
        $query = ['publishable_key' => $this->key, 'redirect_uri' => $input['redirectUri']];
        if (($input['state'] ?? '') !== '') {
            $query['state'] = $input['state'];
        }
        if (($input['country'] ?? '') !== '') {
            $query['country'] = $input['country'];
        }
        return $this->baseUrl . '/v1/oauth/google/start?' . http_build_query($query, '', '&', PHP_QUERY_RFC3986);
    }

    /**
     * On the redirect URI: exchanges the `fox_code` query parameter for a session; returns
     * `signed_in` or `mfa_required` like `signIn()`. When the return carries
     * `fox_status=country_required` and `fox_ticket` instead, ask the user's country and call
     * `completeGoogleSignUp()`; `fox_error` means the sign-in did not finish.
     *
     * @return array{status: 'signed_in', user: User}|array{status: 'mfa_required', mfaToken: string}
     */
    public function exchangeGoogleCode(string $code): array
    {
        return $this->completeSignIn('/v1/client/oauth/token', ['code' => $code]);
    }

    /**
     * New Google user: creates the account in the chosen country and signs in.
     *
     * @param array{ticket: string, country: string} $input
     * @return array{status: 'signed_in', user: User}|array{status: 'mfa_required', mfaToken: string}
     */
    public function completeGoogleSignUp(array $input): array
    {
        return $this->completeSignIn('/v1/client/oauth/complete', [
            'ticket' => $input['ticket'],
            'country' => $input['country'],
        ]);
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
            $data = $this->post('/v1/client/token', ['refresh_token' => $session['refresh_token']]) ?? [];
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

    /** Ends the session on the server and locally. */
    public function signOut(): void
    {
        $session = $this->session;
        $this->clear();
        if ($session !== null) {
            try {
                $this->post('/v1/client/sign_out', ['refresh_token' => $session['refresh_token']]);
            } catch (FoxLoginError $e) {
                // Already signed out locally; the server session expires on its own.
            }
        }
    }
}
