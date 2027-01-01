<?php

declare(strict_types=1);

namespace FoxLogin\Frontend;

use FoxLogin\FoxLoginError;
use FoxLogin\User;
use FoxLogin\Validate;

/**
 * Sign-in with Google, Microsoft, GitHub and Apple, and the page the provider returns to.
 *
 * A frontend feature unit: static functions that take the core client first. Composer loads
 * this class only when the application calls it.
 *
 * ```php
 * use FoxLogin\Frontend\FoxLoginFrontend;
 * use FoxLogin\Frontend\Social;
 *
 * $fox = new FoxLoginFrontend(['publishableKey' => 'pk_live_eu_...']);
 * Social::oauthSignInUrl($fox, ['provider' => 'github', 'redirectUri' => $uri, 'state' => $state]);
 * ```
 */
final class Social
{
    private const PROVIDERS = ['google', 'microsoft', 'github', 'apple'];

    /** How long the state and verifier of a started sign-in are kept after the last start. */
    private const LIFE_MS = 15 * 60_000;

    private const KEPT = 'social';

    private function __construct()
    {
    }

    /**
     * The URL that starts Google sign-in; redirect the browser to it. `redirectUri` must be one of
     * the application's redirect URLs. Fox Login picks the Google app itself (its own, or the
     * application's own when set up in the dashboard), so the URL is the same in both modes.
     *
     * The URL always carries `state` and an S256 `code_challenge`: the SDK makes them (or uses
     * your `state`) and keeps them 15 minutes for `handleRedirect()`. A web backend keeps its own
     * per visitor: pass `state` and `codeChallenge` (`Hosted::createPkce()`) here, and the state
     * and `codeVerifier` on return; nothing is stored then.
     *
     * @param array{redirectUri: string, state?: string, codeChallenge?: string, country?: string} $input
     */
    public static function googleSignInUrl(FoxLoginFrontend $fox, array $input): string
    {
        return self::oauthSignInUrl($fox, ['provider' => 'google'] + $input);
    }

    /**
     * The URL that starts sign-in with `provider` (`google`, `microsoft`, `github` or `apple`);
     * redirect the browser to it. The return is handled by `Social::handleRedirect()` the same way for
     * every provider. Any other provider throws `invalid_provider` (status 0,
     * `getDetails()['field'] === 'provider'`).
     *
     * @param array{provider: string, redirectUri: string, state?: string, codeChallenge?: string, country?: string} $input
     */
    public static function oauthSignInUrl(FoxLoginFrontend $fox, array $input): string
    {
        $provider = (string) ($input['provider'] ?? '');
        if (!in_array($provider, self::PROVIDERS, true)) {
            throw new FoxLoginError(0, 'invalid_provider', 'Provider must be one of: google, microsoft, github, apple.', false, null, null, ['field' => 'provider']);
        }
        $query = ['publishable_key' => $fox->publishableKey(), 'redirect_uri' => $input['redirectUri']];
        $state = (string) ($input['state'] ?? '');
        $challenge = (string) ($input['codeChallenge'] ?? '');
        if ($challenge === '') {
            // Reused while live: a page with one URL per provider button keeps all of them valid.
            $kept = self::pending($fox);
            if ($state === '') {
                $state = $kept['s'] ?? Hosted::createPkce()['verifier'];
            }
            $verifier = $kept['v'] ?? Hosted::createPkce()['verifier'];
            $fox->keepValue(self::KEPT, json_encode(['s' => $state, 'v' => $verifier, 'at' => self::nowMs()], JSON_THROW_ON_ERROR));
            $challenge = Hosted::pkceChallenge($verifier);
        } elseif ($state === '') {
            throw new FoxLoginError(0, 'invalid_state', 'Pass state together with codeChallenge.');
        }
        $query += ['state' => $state, 'code_challenge' => $challenge, 'code_challenge_method' => 'S256'];
        if (($input['country'] ?? '') !== '') {
            $query['country'] = $input['country'];
        }
        return $fox->pageUrl($fox->entryHost() . '/v1/oauth/' . $provider . '/start?' . http_build_query($query, '', '&', PHP_QUERY_RFC3986));
    }

    /**
     * Call on the redirect URI of a social sign-in (Google, Microsoft, GitHub, Apple) with its
     * query parameters (`$_GET`). Returns `null` when they are not a social return; magic-link
     * returns (`fox_magic`) are left to `MagicLink::handleMagicLinkRedirect()` (and
     * `FoxLogin::handleRedirect()` does both). Otherwise signs in (`signed_in` / `mfa_required` /
     * `mfa_setup_required`, the code is exchanged at `fox_region`), or, for a new user, asks
     * first: `country_required` (the country) or `profile_required` (the application's required
     * fields in `fields`, plus the country when `country` is null). Then call
     * `Social::completeGoogleSignUp()`. Throws `FoxLoginError` with the code from `fox_error` when the
     * sign-in did not finish. The return's `state` must equal `$expectedState`, or the one the SDK
     * kept when it built the start URL; otherwise, or when there is neither, `invalid_state`.
     *
     * ```php
     * $r = Social::handleRedirect($fox, $_GET, $_SESSION['fox_state'] ?? null);
     * ```
     *
     * @param array<string, mixed> $query
     * @return array{status: 'signed_in', user: User}|array{status: 'mfa_required'|'mfa_setup_required', mfaToken: string}|array{status: 'country_required', ticket: string}|array{status: 'profile_required', ticket: string, fields: list<string>, country: ?string}|null
     */
    public static function handleRedirect(FoxLoginFrontend $fox, array $query, ?string $expectedState = null, ?string $codeVerifier = null): ?array
    {
        $q = static fn (string $k): ?string => isset($query[$k]) && is_string($query[$k]) ? $query[$k] : null;
        if ($q('fox_code') === null && $q('fox_status') === null && $q('fox_error') === null) {
            return null;
        }
        $expected = (string) $expectedState;
        if ($expected === '') {
            $expected = self::pending($fox)['s'] ?? '';
        }
        $refused = new FoxLoginError(400, 'invalid_state', 'The sign-in did not start in this browser. Start again.');
        if ($expected !== '' && $q('state') !== $expected) {
            throw $refused;
        }
        $err = $q('fox_error');
        if ($err !== null && $err !== '') {
            throw new FoxLoginError(400, $err, "The sign-in did not finish ({$err}).", $err !== 'access_denied' && $err !== 'email_not_verified');
        }
        if ($expected === '') {
            throw $refused;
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
        return self::exchangeGoogleCode($fox, $q('fox_code') ?? '', $q('fox_region'), $codeVerifier);
    }

    /**
     * On the redirect URI: exchanges the `fox_code` query parameter for a session; returns
     * `signed_in` or `mfa_required` like `signIn()`. When the return carries
     * `fox_status=country_required` and `fox_ticket` instead, ask the user's country and call
     * `completeGoogleSignUp()`; `fox_error` means the sign-in did not finish.
     *
     * Pass the `fox_region` query parameter as `$region`: the code was issued by the user's region,
     * which may not be the entry one. Sends `$codeVerifier`, or the one the SDK kept. It does not
     * check `state`: compare it yourself, or use `handleRedirect()`.
     *
     * ```php
     * Social::exchangeGoogleCode($fox, $_GET['fox_code'], $_GET['fox_region'] ?? null);
     * ```
     *
     * @return array{status: 'signed_in', user: User}|array{status: 'mfa_required'|'mfa_setup_required', mfaToken: string}
     */
    public static function exchangeGoogleCode(FoxLoginFrontend $fox, string $code, ?string $region = null, ?string $codeVerifier = null): array
    {
        $host = $region !== null && $region !== '' ? $fox->hostOf($region) : $fox->entryHost();
        $kept = (string) $codeVerifier === '' ? self::pending($fox) : null;
        $verifier = $kept['v'] ?? (string) $codeVerifier;
        $body = ['code' => $code] + ($verifier !== '' ? ['code_verifier' => $verifier] : []);
        $result = $fox->completeSignIn('/v1/client/oauth/token', $body, $host);
        if ($kept !== null) {
            $fox->keepValue(self::KEPT, null);
        }
        return $result;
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
    public static function completeGoogleSignUp(FoxLoginFrontend $fox, array $input): array
    {
        $phone = $input['profile']['phone'] ?? null;
        if (is_string($phone) && trim($phone) !== '' && Validate::normalizePhone($phone) === null) {
            throw Support::invalidPhone();
        }
        $body = ['ticket' => $input['ticket']];
        if (isset($input['country']) && $input['country'] !== '') {
            $body['country'] = $input['country'];
        }
        if (isset($input['profile'])) {
            $body['profile'] = $input['profile'];
        }
        return $fox->completeSignIn('/v1/client/oauth/complete', $body);
    }

    private static function nowMs(): int
    {
        return (int) (microtime(true) * 1000);
    }

    /** @return array{s: string, v: string, at: int}|null the live started sign-in */
    private static function pending(FoxLoginFrontend $fox): ?array
    {
        $raw = $fox->keptValue(self::KEPT);
        $kept = $raw !== null ? json_decode($raw, true) : null;
        if (!is_array($kept) || !is_string($kept['s'] ?? null) || !is_string($kept['v'] ?? null) || !is_int($kept['at'] ?? null)) {
            return null;
        }
        return self::nowMs() - $kept['at'] < self::LIFE_MS ? $kept : null;
    }
}
