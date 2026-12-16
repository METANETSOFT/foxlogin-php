<?php

declare(strict_types=1);

namespace FoxLogin\Frontend;

use FoxLogin\FoxLoginError;
use FoxLogin\User;

/**
 * Passkeys (WebAuthn). PHP runs on the server: the browser runs the WebAuthn prompt with
 * `options` (navigator.credentials.create / .get with { publicKey: options }) and posts the
 * credential's JSON (credential.toJSON()) back; pass it here as an array or a JSON string.
 *
 * A frontend feature unit: static functions that take the core client first. Composer loads
 * this class only when the application calls it.
 *
 * ```php
 * use FoxLogin\Frontend\FoxLoginFrontend;
 * use FoxLogin\Frontend\Passkeys;
 *
 * $fox = new FoxLoginFrontend(['publishableKey' => 'pk_live_eu_...']);
 * Passkeys::listPasskeys($fox);
 * ```
 */
final class Passkeys
{
    private function __construct()
    {
    }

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
    public static function startPasskeyRegistration(FoxLoginFrontend $fox): array
    {
        return self::challenge($fox->authed('POST', '/v1/client/passkeys/register/start'));
    }

    /**
     * Step 2: the authenticator's answer. Without `name` the server names the passkey.
     *
     * @param array{passkeyToken: string, credential: array<string, mixed>|string, name?: string} $input
     * @return array{id: string, name: string, backedUp: bool, createdAt: ?string, lastUsedAt: ?string}
     */
    public static function finishPasskeyRegistration(FoxLoginFrontend $fox, array $input): array
    {
        $body = ['passkey_token' => $input['passkeyToken'], 'credential' => self::credential($input['credential'] ?? null)];
        if (($input['name'] ?? '') !== '') {
            $body['name'] = $input['name'];
        }
        return self::passkey($fox->authed('POST', '/v1/client/passkeys/register/finish', $body));
    }

    /**
     * The signed-in user's passkeys.
     *
     * @return list<array{id: string, name: string, backedUp: bool, createdAt: ?string, lastUsedAt: ?string}>
     */
    public static function listPasskeys(FoxLoginFrontend $fox): array
    {
        $r = $fox->authed('GET', '/v1/client/passkeys') ?? [];
        $items = is_array($r['data'] ?? null) ? $r['data'] : [];
        return array_values(array_map(static fn (array $p): array => self::passkey($p), array_filter($items, 'is_array')));
    }

    /**
     * Renames one of the signed-in user's passkeys.
     *
     * @param array{id: string, name: string} $input
     * @return array{id: string, name: string, backedUp: bool, createdAt: ?string, lastUsedAt: ?string}
     */
    public static function renamePasskey(FoxLoginFrontend $fox, array $input): array
    {
        return self::passkey($fox->authed('PATCH', '/v1/client/passkeys/' . rawurlencode((string) $input['id']), ['name' => $input['name']]));
    }

    /**
     * Removes one of the signed-in user's passkeys.
     *
     * @param array{id: string} $input
     */
    public static function deletePasskey(FoxLoginFrontend $fox, array $input): void
    {
        $fox->authed('DELETE', '/v1/client/passkeys/' . rawurlencode((string) $input['id']));
    }

    /**
     * Starts a sign-in with a passkey, with no email typed: the request options.
     *
     * @return array{passkeyToken: string, options: array<string, mixed>, expiresIn: int}
     */
    public static function startPasskeySignIn(FoxLoginFrontend $fox): array
    {
        return self::challenge($fox->sendRequest(
            'POST',
            $fox->entryHost() . '/v1/client/sign_in/passkey',
            ['X-Fox-Publishable-Key' => $fox->publishableKey()]
        ));
    }

    /**
     * Sends the authenticator's answer and signs the user in.
     *
     * @param array{passkeyToken: string, credential: array<string, mixed>|string} $input
     * @return array{status: 'signed_in', user: User}|array{status: 'mfa_required'|'mfa_setup_required', mfaToken: string, factors?: list<string>}
     */
    public static function finishPasskeySignIn(FoxLoginFrontend $fox, array $input): array
    {
        $body = ['passkey_token' => $input['passkeyToken'], 'credential' => self::credential($input['credential'] ?? null)];
        return $fox->completeSignIn('/v1/client/sign_in/passkey/verify', $body, $fox->entryHost());
    }

    /**
     * The request options for the user's passkey during a sign-in that returned `mfa_required`
     * with `passkey` in its `factors`.
     *
     * @param array{mfaToken: string} $input
     * @return array{passkeyToken: string, options: array<string, mixed>, expiresIn: int}
     */
    public static function startPasskeyMfa(FoxLoginFrontend $fox, array $input): array
    {
        $mfaToken = (string) $input['mfaToken'];
        return self::challenge($fox->post('/v1/client/sign_in/mfa/passkey', ['mfa_token' => $mfaToken], $fox->mfaHost($mfaToken)));
    }

    /**
     * Uses the passkey as the second factor: finishes the sign-in, stores the session and
     * returns the user.
     *
     * @param array{mfaToken: string, passkeyToken: string, credential: array<string, mixed>|string} $input
     */
    public static function finishPasskeyMfa(FoxLoginFrontend $fox, array $input): User
    {
        $mfaToken = (string) $input['mfaToken'];
        $body = [
            'mfa_token' => $mfaToken,
            'passkey_token' => $input['passkeyToken'],
            'credential' => self::credential($input['credential'] ?? null),
        ];
        return $fox->finishMfa($mfaToken, $fox->post('/v1/client/sign_in/mfa/passkey/verify', $body, $fox->mfaHost($mfaToken)) ?? []);
    }
}
