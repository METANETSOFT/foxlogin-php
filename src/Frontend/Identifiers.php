<?php

declare(strict_types=1);

namespace FoxLogin\Frontend;

use FoxLogin\FoxLoginError;
use FoxLogin\Identifier;
use FoxLogin\User;
use FoxLogin\Validate;

/**
 * The signed-in user manages their sign-in identifiers (emails, phone numbers, usernames):
 * list them, add / change / delete one through a verified change flow, make one primary, and
 * dispute or undo a change made by someone else.
 *
 * A frontend feature unit: static functions that take the core client first. Composer loads
 * this class only when the application calls it. Calls use the signed-in user's access token,
 * or, while a sign-in waits for requirements (`verification_required`, `data_required`), its
 * restricted token.
 *
 * A change runs in steps; `startIdentifierChange()` returns them (`steps`, each with `done`).
 * Adding or changing an email or phone: `factor` then `new_code`. Deleting any identifier, or
 * adding or changing a username: `factor` only. No code goes to the old value: the strong
 * factor proves the account.
 *
 * - `factor`: an authenticator code, a recovery code or a passkey (`submitFactor()`; SMS and
 *   email codes never count). Without one enrolled the change is refused with
 *   `403 strong_factor_required` (`getDetails()['factors']`);
 * - `new_code`: a code sent to the new value once the factor is done
 *   (`confirmIdentifierChange()` applies the change).
 *
 * The first email or phone of an account with no verified channel, or a kind the application
 * requires and the account lacks, needs only `new_code` (a username: nothing). Changes started
 * before 2026-12-15 may still carry a legacy `old_code` step (the deprecated `submitOldCode()`).
 *
 * ```php
 * use FoxLogin\Frontend\Identifiers;
 *
 * $change = Identifiers::startIdentifierChange($fox, ['action' => 'change', 'kind' => 'email', 'identifierId' => $id, 'value' => 'new@example.com']);
 * Identifiers::submitFactor($fox, $change['id'], ['totp' => '123456']);
 * Identifiers::confirmIdentifierChange($fox, $change['id'], ['code' => $codeFromNewMailbox]);
 * ```
 *
 * Errors: `identifier_taken` (409), `last_identifier` (409), `required_identifier` (409),
 * `identifiers_frozen` (423), `plan_limit` (402), `strong_factor_required` (403),
 * `invalid_email` / `invalid_phone` / `invalid_username` (400; status 0 when caught before
 * sending).
 */
final class Identifiers
{
    private function __construct()
    {
    }

    /**
     * The user's identifiers, the strong factors they have (`totp`, `passkey`,
     * `recovery_codes`: each a bool) and whether their identifiers are frozen (a change is
     * disputed).
     *
     * @return array{identifiers: list<Identifier>, factors: array<string, bool>, frozen: bool}
     */
    public static function listIdentifiers(FoxLoginFrontend $fox): array
    {
        $r = $fox->bearerCall('GET', '/v1/client/identifiers') ?? [];
        $factors = [];
        foreach (is_array($r['factors'] ?? null) ? $r['factors'] : [] as $k => $v) {
            $factors[(string) $k] = $v === true;
        }
        return [
            'identifiers' => Identifier::listFrom($r['identifiers'] ?? null),
            'factors' => $factors,
            'frozen' => ($r['frozen'] ?? false) === true,
        ];
    }

    /**
     * Starts adding (`add`), changing (`change`) or deleting (`delete`) an identifier of `kind`
     * (`email`, `phone`, `username`). `identifierId` names the one to change or delete; `value`
     * is the new value (add, change). A phone is normalised to E.164; a malformed value throws
     * before anything is sent. When the flow needs it, the old-value code is sent at once.
     *
     * @param array{action: 'add'|'change'|'delete', kind: 'email'|'phone'|'username', identifierId?: string, value?: string} $input
     * @return array{id: string, action: string, kind: string, steps: list<array{step: string, done: bool}>, factors: list<string>, expiresAt: ?string}
     */
    public static function startIdentifierChange(FoxLoginFrontend $fox, array $input): array
    {
        $kind = (string) $input['kind'];
        $body = ['action' => (string) $input['action'], 'kind' => $kind];
        if (($input['identifierId'] ?? '') !== '') {
            $body['identifier_id'] = (string) $input['identifierId'];
        }
        if (isset($input['value'])) {
            $body['value'] = self::checkValue($kind, (string) $input['value']);
        }
        return self::change($fox->bearerCall('POST', '/v1/client/identifiers/changes', $body));
    }

    /**
     * The code sent to the value being changed (the legacy `old_code` step).
     *
     * @deprecated The server no longer creates an `old_code` step; only identifier changes
     *             started before 2026-12-15 carry one. New changes run `factor` then
     *             `new_code` (email, phone) or `factor` only (delete, username).
     *
     * @return array{id: string, action: string, kind: string, steps: list<array{step: string, done: bool}>, factors: list<string>, expiresAt: ?string}
     */
    public static function submitOldCode(FoxLoginFrontend $fox, string $changeId, string $code): array
    {
        return self::change($fox->bearerCall('POST', self::path($changeId, '/old_code'), ['code' => $code]), $changeId);
    }

    /**
     * The WebAuthn request options for proving the `factor` step with a passkey; pass
     * `passkeyToken` and the authenticator's answer to `submitFactor()`.
     *
     * @return array{passkeyToken: string, options: array<string, mixed>}
     */
    public static function passkeyOptionsForChange(FoxLoginFrontend $fox, string $changeId): array
    {
        $r = $fox->bearerCall('POST', self::path($changeId, '/passkey/options'), []) ?? [];
        return [
            'passkeyToken' => (string) ($r['passkey_token'] ?? ''),
            'options' => is_array($r['options'] ?? null) ? $r['options'] : [],
        ];
    }

    /**
     * The `factor` step: exactly one of an authenticator code (`totp`), a recovery code
     * (`recoveryCode`) or a passkey (`passkeyToken` + `credential`). When the old code and the
     * factor are done, the server sends the code to the new value.
     *
     * @param array{totp?: string, recoveryCode?: string, passkeyToken?: string, credential?: array<string, mixed>|string} $factor
     * @return array{id: string, action: string, kind: string, steps: list<array{step: string, done: bool}>, factors: list<string>, expiresAt: ?string}
     */
    public static function submitFactor(FoxLoginFrontend $fox, string $changeId, array $factor): array
    {
        return self::change($fox->bearerCall('POST', self::path($changeId, '/factor'), self::factorBody($factor)), $changeId);
    }

    /**
     * Applies the change, with the code sent to the new value (`code`; none for a username or a
     * delete). Returns the user and their identifiers; the stored user is updated.
     *
     * @param array{code?: string} $input
     * @return array{user: ?User, identifiers: list<Identifier>}
     */
    public static function confirmIdentifierChange(FoxLoginFrontend $fox, string $changeId, array $input = []): array
    {
        $body = [];
        if (($input['code'] ?? '') !== '') {
            $body['code'] = (string) $input['code'];
        }
        return self::applied($fox, $fox->bearerCall('POST', self::path($changeId, '/confirm'), $body));
    }

    /**
     * Sends the code of the current step again.
     *
     * @return array{status: string}
     */
    public static function resendIdentifierChangeCode(FoxLoginFrontend $fox, string $changeId): array
    {
        return Support::status($fox->bearerCall('POST', self::path($changeId, '/resend'), []), 'code_sent');
    }

    /** Cancels a change that is not applied yet. */
    public static function cancelIdentifierChange(FoxLoginFrontend $fox, string $changeId): void
    {
        $fox->bearerCall('DELETE', self::path($changeId, ''));
    }

    /**
     * Makes a verified extra identifier the primary one of its kind (the one on `User::$email`,
     * `$phone`, `$username`).
     *
     * @return array{user: ?User, identifiers: list<Identifier>}
     */
    public static function makeIdentifierPrimary(FoxLoginFrontend $fox, string $identifierId): array
    {
        return self::applied($fox, $fox->bearerCall('POST', '/v1/client/identifiers/' . rawurlencode($identifierId) . '/primary', []));
    }

    /**
     * "This wasn't me": the token of the link in the notice sent to the old value after a
     * change. Freezes the account's identifiers. No sign-in needed; sent to the entry host.
     * Returns the server's answer (it names the dispute, e.g. `dispute_id`, used by
     * `restoreIdentifierDispute()`). `410 link_stale` when the link no longer applies.
     *
     * @param array{token: string} $input
     * @return array<string, mixed>
     */
    public static function disputeIdentifierChange(FoxLoginFrontend $fox, array $input): array
    {
        return $fox->post('/v1/client/identifiers/dispute', ['token' => (string) $input['token']]) ?? [];
    }

    /**
     * Undoes a disputed change: the old value comes back and the account is unfrozen. Needs the
     * signed-in user and a strong factor enrolled before the change (`totp`, `recoveryCode`, or
     * `passkeyToken` + `credential`).
     *
     * @param array{totp?: string, recoveryCode?: string, passkeyToken?: string, credential?: array<string, mixed>|string} $factor
     * @return array{user: ?User, identifiers: list<Identifier>}
     */
    public static function restoreIdentifierDispute(FoxLoginFrontend $fox, string $disputeId, array $factor): array
    {
        return self::applied(
            $fox,
            $fox->bearerCall('POST', '/v1/client/identifiers/disputes/' . rawurlencode($disputeId) . '/restore', self::factorBody($factor))
        );
    }

    private static function path(string $changeId, string $rest): string
    {
        return '/v1/client/identifiers/changes/' . rawurlencode($changeId) . $rest;
    }

    private static function checkValue(string $kind, string $value): string
    {
        $v = trim($value);
        if ($kind === 'email' && !Validate::isValidEmail($v)) {
            throw new FoxLoginError(0, FoxLoginError::INVALID_EMAIL, 'Enter a valid email address.', false, null, null, ['field' => 'email']);
        }
        if ($kind === 'phone') {
            return Validate::normalizePhone($v) ?? throw new FoxLoginError(
                0,
                FoxLoginError::INVALID_PHONE,
                'Enter the phone number with its country code, such as +905321234567.',
                false,
                null,
                null,
                ['field' => 'phone']
            );
        }
        if ($kind === 'username' && !Validate::isValidUsername($v)) {
            throw new FoxLoginError(0, FoxLoginError::INVALID_USERNAME, 'A username is 3 to 32 characters: letters, digits, _ . and -.', false, null, null, ['field' => 'username']);
        }
        return $v;
    }

    /**
     * @param array<string, mixed> $factor
     * @return array<string, mixed>
     */
    private static function factorBody(array $factor): array
    {
        $body = [];
        if (($factor['totp'] ?? '') !== '') {
            $body['totp'] = (string) $factor['totp'];
        }
        if (($factor['recoveryCode'] ?? '') !== '') {
            $body['recovery_code'] = (string) $factor['recoveryCode'];
        }
        if (($factor['passkeyToken'] ?? '') !== '') {
            $body['passkey_token'] = (string) $factor['passkeyToken'];
            $credential = $factor['credential'] ?? null;
            $body['credential'] = is_string($credential) ? json_decode($credential, true) ?? $credential : $credential;
        }
        if (count(array_intersect(array_keys($body), ['totp', 'recovery_code', 'passkey_token'])) !== 1) {
            throw new FoxLoginError(0, 'invalid_field', 'Give exactly one factor: totp, recoveryCode, or passkeyToken with credential.', false, null, null, ['field' => 'factor']);
        }
        return $body;
    }

    /**
     * @param array<string, mixed>|null $r
     * @return array{id: string, action: string, kind: string, steps: list<array{step: string, done: bool}>, factors: list<string>, expiresAt: ?string}
     */
    private static function change(?array $r, string $id = ''): array
    {
        $c = is_array($r['change'] ?? null) ? $r['change'] : ($r ?? []);
        $steps = [];
        foreach (is_array($c['steps'] ?? null) ? $c['steps'] : [] as $step) {
            if (is_array($step)) {
                $steps[] = ['step' => (string) ($step['step'] ?? ''), 'done' => ($step['done'] ?? false) === true];
            }
        }
        return [
            'id' => (string) ($c['id'] ?? $id),
            'action' => (string) ($c['action'] ?? ''),
            'kind' => (string) ($c['kind'] ?? ''),
            'steps' => $steps,
            'factors' => is_array($c['factors'] ?? null) ? array_values(array_map('strval', array_filter($c['factors'], 'is_string'))) : [],
            'expiresAt' => is_string($c['expires_at'] ?? null) ? $c['expires_at'] : null,
        ];
    }

    /**
     * @param array<string, mixed>|null $r
     * @return array{user: ?User, identifiers: list<Identifier>}
     */
    private static function applied(FoxLoginFrontend $fox, ?array $r): array
    {
        $user = is_array($r['user'] ?? null) && isset($r['user']['id']) ? User::fromArray($r['user']) : null;
        if ($user !== null) {
            $fox->replaceUser($user);
        }
        $identifiers = Identifier::listFrom($r['identifiers'] ?? null);
        if ($identifiers === [] && $user?->identifiers !== null) {
            $identifiers = $user->identifiers;
        }
        return ['user' => $user, 'identifiers' => $identifiers];
    }
}
