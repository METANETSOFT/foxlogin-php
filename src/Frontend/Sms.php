<?php

declare(strict_types=1);

namespace FoxLogin\Frontend;

use FoxLogin\User;
use FoxLogin\Validate;

/**
 * Sign-in with a code texted to the user's phone.
 *
 * A frontend feature unit: static functions that take the core client first. Composer loads
 * this class only when the application calls it.
 *
 * ```php
 * use FoxLogin\Frontend\FoxLoginFrontend;
 * use FoxLogin\Frontend\Sms;
 *
 * $fox = new FoxLoginFrontend(['publishableKey' => 'pk_live_eu_...']);
 * Sms::sendSmsCode($fox, ['phone' => '+905321234567']);
 * ```
 */
final class Sms
{
    private function __construct()
    {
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
    public static function sendSmsCode(FoxLoginFrontend $fox, array $input): array
    {
        $phone = Validate::normalizePhone((string) ($input['phone'] ?? ''));
        if ($phone === null) {
            throw Support::invalidPhone();
        }
        /** @var array{status: string} $result */
        $result = $fox->post('/v1/client/sign_in/sms', ['phone' => $phone], $fox->hostForPhone($phone)) ?? ['status' => 'code_sent'];
        return $result;
    }

    /**
     * SMS sign-in, step 2: the code from the SMS signs the user in (or asks for 2FA).
     *
     * @param array{phone: string, code: string} $input
     * @return array{status: 'signed_in', user: User}|array{status: 'mfa_required'|'mfa_setup_required', mfaToken: string}
     */
    public static function signInWithSms(FoxLoginFrontend $fox, array $input): array
    {
        $phone = Validate::normalizePhone($input['phone']) ?? $input['phone'];
        return $fox->completeSignIn(
            '/v1/client/sign_in/sms/verify',
            ['phone' => $phone, 'code' => $input['code']],
            $fox->hostForPhone($phone)
        );
    }
}
