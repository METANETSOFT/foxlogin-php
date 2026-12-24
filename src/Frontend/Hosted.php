<?php

declare(strict_types=1);

namespace FoxLogin\Frontend;

use FoxLogin\FoxLoginError;
use FoxLogin\User;

/**
 * The sign-in pages Fox Login hosts for the application (with PKCE).
 *
 * A frontend feature unit: static functions that take the core client first. Composer loads
 * this class only when the application calls it.
 *
 * ```php
 * use FoxLogin\Frontend\FoxLoginFrontend;
 * use FoxLogin\Frontend\Hosted;
 *
 * $fox = new FoxLoginFrontend(['publishableKey' => 'pk_live_eu_...']);
 * Hosted::hostedSignInUrl($fox, ['redirectUri' => $uri, 'state' => $state, 'codeChallenge' => $pkce['challenge']]);
 * ```
 */
final class Hosted
{
    private const PAGES = ['sign-in', 'sign-up', 'reset-password'];

    private function __construct()
    {
    }

    /**
     * A random PKCE code verifier (43 characters) and its S256 challenge, for the hosted pages
     * and for magic links. Keep `verifier` (in the user's PHP session) until the return.
     *
     * @return array{verifier: string, challenge: string}
     */
    public static function createPkce(): array
    {
        $verifier = rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
        return ['verifier' => $verifier, 'challenge' => self::pkceChallenge($verifier)];
    }

    /** @internal The S256 challenge of a PKCE verifier (RFC 7636): base64url, no padding. */
    public static function pkceChallenge(string $verifier): string
    {
        return rtrim(strtr(base64_encode(hash('sha256', $verifier, true)), '+/', '-_'), '=');
    }

    /**
     * The URL of a page Fox Login hosts for the application; redirect the browser to it. `page`
     * is `sign-in` (default), `sign-up` or `reset-password`; `locale` `en`, `tr` or `de`. Keep
     * `state` (required) and the PKCE verifier; the page returns to `redirectUri` with `code`,
     * `state` and `fox_region` for `handleHostedRedirect()`.
     *
     * @param array{redirectUri: string, state: string, codeChallenge: string, page?: string, locale?: string} $input
     */
    public static function hostedSignInUrl(FoxLoginFrontend $fox, array $input): string
    {
        $page = ($input['page'] ?? '') !== '' ? (string) $input['page'] : 'sign-in';
        if (!in_array($page, self::PAGES, true)) {
            throw new FoxLoginError(0, 'invalid_field', 'page must be sign-in, sign-up or reset-password.', false, null, null, ['field' => 'page']);
        }
        if (($input['state'] ?? '') === '') {
            throw new FoxLoginError(0, 'invalid_state', 'state is required: keep it and compare it on return.');
        }
        $query = [
            'publishable_key' => $fox->publishableKey(),
            'redirect_uri' => $input['redirectUri'],
            'state' => $input['state'],
            'code_challenge' => $input['codeChallenge'],
            'code_challenge_method' => 'S256',
        ];
        if (($input['locale'] ?? '') !== '') {
            $query['locale'] = $input['locale'];
        }
        return $fox->pageUrl($fox->entryHost() . '/hosted/' . $page . '?' . http_build_query($query, '', '&', PHP_QUERY_RFC3986));
    }

    /**
     * Exchanges the code a hosted page returned for a session, at the region in `fox_region`
     * (`region`; left out, the entry host). A refused code is `invalid_grant` (400) with
     * `getDetails()['reason']`.
     *
     * @param array{code: string, codeVerifier: string, redirectUri: string, region?: ?string} $input
     * @return array{status: 'signed_in', user: User}|array{status: 'mfa_required'|'mfa_setup_required', mfaToken: string, factors?: list<string>}
     */
    public static function exchangeHostedCode(FoxLoginFrontend $fox, array $input): array
    {
        $region = $input['region'] ?? null;
        $host = is_string($region) && trim($region) !== '' ? $fox->hostOf($region) : $fox->entryHost();
        return $fox->completeSignIn('/v1/client/hosted/token', [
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
    public static function handleHostedRedirect(FoxLoginFrontend $fox, array $query, array $kept): ?array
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
        return self::exchangeHostedCode($fox, [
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
    public static function hostedSignOutUrl(FoxLoginFrontend $fox, array $input): ?string
    {
        $sessionId = $fox->sessionId();
        if (!is_string($sessionId) || $sessionId === '') {
            return null;
        }
        $query = ['publishable_key' => $fox->publishableKey(), 'redirect_uri' => $input['redirectUri'], 'session_id' => $sessionId];
        if (($input['state'] ?? '') !== '') {
            $query['state'] = $input['state'];
        }
        if (($input['locale'] ?? '') !== '') {
            $query['locale'] = $input['locale'];
        }
        return $fox->pageUrl($fox->sessionHost() . '/hosted/sign-out?' . http_build_query($query, '', '&', PHP_QUERY_RFC3986));
    }
}
