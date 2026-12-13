<?php

declare(strict_types=1);

namespace FoxLogin\Frontend;

use FoxLogin\FoxLoginError;
use FoxLogin\User;
use FoxLogin\Validate;

/**
 * Two-factor authentication: authenticator app (TOTP), SMS second factor, and step-up.
 *
 * A frontend feature unit: static functions that take the core client first. Composer loads
 * this class only when the application calls it.
 *
 * ```php
 * use FoxLogin\Frontend\FoxLoginFrontend;
 * use FoxLogin\Frontend\Mfa;
 *
 * $fox = new FoxLoginFrontend(['publishableKey' => 'pk_live_eu_...']);
 * Mfa::setupTotp($fox);
 * ```
 */
final class Mfa
{
    private function __construct()
    {
    }

    /**
     * Starts two-factor setup: returns the secret and an `otpauth://` URL to show as a QR code.
     * For the signed-in user, or with `mfaToken` from `mfa_setup_required` during a sign-in in an
     * application that requires 2FA. Not active until `Mfa::enableTotp()`.
     *
     * @param array{mfaToken?: string} $input
     * @return array{secret: string, otpauthUrl: string}
     */
    public static function setupTotp(FoxLoginFrontend $fox, array $input = []): array
    {
        $r = $fox->mfaCall('/v1/client/mfa/totp/setup', [], $input['mfaToken'] ?? null) ?? [];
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
    public static function enableTotp(FoxLoginFrontend $fox, array $input): array
    {
        $mfaToken = $input['mfaToken'] ?? null;
        $r = $fox->mfaCall('/v1/client/mfa/totp/enable', ['code' => $input['code']], $mfaToken) ?? [];
        $user = null;
        if ($mfaToken !== null && $mfaToken !== '' && isset($r['user'], $r['access_token'])) {
            $user = $fox->finishMfa($mfaToken, $r);
        }
        $codes = is_array($r['recovery_codes'] ?? null) ? array_values(array_map('strval', $r['recovery_codes'])) : [];
        return ['recoveryCodes' => $codes, 'user' => $user];
    }

    /**
     * Turns 2FA off for the signed-in user; needs a current code (or a recovery code).
     *
     * @param array{code: string} $input
     */
    public static function disableTotp(FoxLoginFrontend $fox, array $input): void
    {
        $fox->mfaCall('/v1/client/mfa/totp/disable', ['code' => $input['code']]);
    }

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
    public static function stepUp(FoxLoginFrontend $fox, array $input): array
    {
        $password = (string) ($input['password'] ?? '');
        $code = (string) ($input['code'] ?? '');
        if (($password !== '') === ($code !== '')) {
            throw new FoxLoginError(0, 'invalid_field', 'Give the password or a code, not both.', false, null, null, ['field' => $password !== '' ? 'code' : 'password']);
        }
        $r = $fox->authed('POST', '/v1/client/step_up', $password !== '' ? ['password' => $password] : ['code' => $code]) ?? [];
        $fox->applyStepUp($r);
        return [
            'authTime' => (int) ($r['auth_time'] ?? 0),
            'amr' => is_array($r['amr'] ?? null) ? array_values(array_filter($r['amr'], 'is_string')) : [],
            'mfa' => ($r['mfa'] ?? false) === true,
        ];
    }

    /**
     * Texts the code during a sign-in that returned `mfa_required` with `sms` in its `factors`.
     * Then call `$fox->verifyMfa(['mfaToken' => ..., 'code' => ..., 'factor' => 'sms'])`.
     *
     * @param array{mfaToken: string} $input
     * @return array{status: string}
     */
    public static function sendMfaSmsCode(FoxLoginFrontend $fox, array $input): array
    {
        $mfaToken = (string) $input['mfaToken'];
        $result = $fox->post('/v1/client/sign_in/mfa/sms', ['mfa_token' => $mfaToken], $fox->mfaHost($mfaToken));
        return Support::status($result, 'code_sent');
    }

    /**
     * Starts SMS two-factor setup: texts a code to `phone`. For the signed-in user, or with the
     * `mfaToken` of `mfa_setup_required`. A malformed number throws `invalid_field` (status 0)
     * before anything is sent.
     *
     * @param array{phone: string, mfaToken?: string} $input
     * @return array{status: string}
     */
    public static function setupSmsMfa(FoxLoginFrontend $fox, array $input): array
    {
        $phone = Validate::normalizePhone((string) ($input['phone'] ?? ''));
        if ($phone === null) {
            throw Support::invalidPhone();
        }
        return Support::status($fox->mfaCall('/v1/client/mfa/sms/setup', ['phone' => $phone], $input['mfaToken'] ?? null), 'code_sent');
    }

    /**
     * Turns SMS two-factor on with the texted code. With `mfaToken` the waiting sign-in finishes
     * too (the session is stored) and `user` is the signed-in user.
     *
     * @param array{code: string, mfaToken?: string} $input
     * @return array{phone: string, user: ?User}
     */
    public static function enableSmsMfa(FoxLoginFrontend $fox, array $input): array
    {
        $mfaToken = $input['mfaToken'] ?? null;
        $r = $fox->mfaCall('/v1/client/mfa/sms/enable', ['code' => $input['code']], $mfaToken) ?? [];
        $user = null;
        if ($mfaToken !== null && $mfaToken !== '' && isset($r['user'], $r['access_token'])) {
            $user = $fox->finishMfa($mfaToken, $r);
        }
        return ['phone' => is_string($r['phone'] ?? null) ? $r['phone'] : '', 'user' => $user];
    }

    /**
     * Texts a code to the signed-in user's two-factor phone (to remove the factor, or for
     * `Mfa::stepUp()`).
     *
     * @return array{status: string}
     */
    public static function sendSmsMfaCode(FoxLoginFrontend $fox): array
    {
        return Support::status($fox->mfaCall('/v1/client/mfa/sms/send', []), 'code_sent');
    }

    /**
     * Turns SMS two-factor off for the signed-in user; needs a current code.
     *
     * @param array{code: string} $input
     */
    public static function removeSmsMfa(FoxLoginFrontend $fox, array $input): void
    {
        $fox->mfaCall('/v1/client/mfa/sms/remove', ['code' => $input['code']]);
    }
}
