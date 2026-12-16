<?php

declare(strict_types=1);

namespace FoxLogin\Frontend;

use FoxLogin\FoxLoginError;
use FoxLogin\User;

/**
 * Invitation links (`fit_…` tokens): what they invite to, and accepting them.
 *
 * A frontend feature unit: static functions that take the core client first. Composer loads
 * this class only when the application calls it.
 *
 * ```php
 * use FoxLogin\Frontend\FoxLoginFrontend;
 * use FoxLogin\Frontend\Invitations;
 *
 * $fox = new FoxLoginFrontend(['publishableKey' => 'pk_live_eu_...']);
 * Invitations::lookupInvitation($fox, ['token' => $token]);
 * ```
 */
final class Invitations
{
    private function __construct()
    {
    }

    /**
     * What an invitation link (`fit_…` token) invites to: the application, the email (already
     * verified), the country, prefilled name and profile, the fields to fill in and whether a
     * password may or must be set. Sent to the region the token names (following one
     * `wrong_region` answer).
     *
     * @param array{token: string} $input
     * @return array{status: string, application: array{id: string, name: string}, email: string, country: ?string, name: ?string, profile: array<string, mixed>, inviterName: ?string, labels: array<string, string|list<string>>, redirectUrl: ?string, expiresAt: ?string, password: array{allowed: bool, required: bool}, userFields: array<string, mixed>}
     */
    public static function lookupInvitation(FoxLoginFrontend $fox, array $input): array
    {
        $token = (string) $input['token'];
        try {
            $r = $fox->post('/v1/client/invitations/lookup', ['token' => $token], $fox->hostOfToken($token, 'fit'));
        } catch (FoxLoginError $e) {
            $r = $fox->post('/v1/client/invitations/lookup', ['token' => $token], $fox->wrongRegionHost($e) ?? throw $e);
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
    public static function acceptInvitation(FoxLoginFrontend $fox, array $input): array
    {
        Support::checkProfilePhone($input['profile'] ?? null);
        $token = (string) $input['token'];
        $body = ['token' => $token];
        foreach (['password', 'name', 'profile'] as $k) {
            if (isset($input[$k])) {
                $body[$k] = $input[$k];
            }
        }
        try {
            return $fox->completeSignIn('/v1/client/invitations/accept', $body, $fox->hostOfToken($token, 'fit'));
        } catch (FoxLoginError $e) {
            return $fox->completeSignIn('/v1/client/invitations/accept', $body, $fox->wrongRegionHost($e) ?? throw $e);
        }
    }
}
