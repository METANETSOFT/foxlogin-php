<?php

declare(strict_types=1);

namespace FoxLogin\Frontend;

use FoxLogin\FoxLoginError;
use FoxLogin\User;

/**
 * Magic links: a sign-in link by email, the page it returns to, and the six-digit code for an
 * email opened on another device. A link only signs in the browser that asked for it (PKCE, S256).
 *
 * A frontend feature unit: static functions that take the core client first. Composer loads
 * this class only when the application calls it.
 *
 * ```php
 * use FoxLogin\Frontend\FoxLoginFrontend;
 * use FoxLogin\Frontend\MagicLink;
 * use FoxLogin\PhpSessionStorage;
 *
 * $fox = new FoxLoginFrontend(['publishableKey' => 'pk_live_eu_...', 'storage' => new PhpSessionStorage()]);
 * MagicLink::sendMagicLink($fox, ['email' => $email, 'redirectUri' => $uri]);
 * // on $uri:
 * $r = MagicLink::handleMagicLinkRedirect($fox, $_GET);
 * ```
 */
final class MagicLink
{
    /** A magic link lives 15 minutes; its verifier is kept that long after the last request. */
    private const LIFE_MS = 15 * 60_000;
    private const KEPT = 'magic';

    private function __construct()
    {
    }

    /**
     * Emails a sign-in link. `redirectUri` is your page the link returns to (one of the
     * application's redirect URLs), with `fox_magic` and `fox_region` in the query:
     * `MagicLink::handleMagicLinkRedirect($fox, $_GET)` (or `FoxLogin::handleRedirect()`) signs in
     * there. Always resolves to `['status' => 'link_sent']`.
     *
     * The link works once, for 15 minutes, and only for the visitor who asked: the SDK keeps a
     * PKCE verifier in the client's `storage` and sends its challenge. Asking again keeps the
     * verifier, so an earlier link still works. The email also carries a six-digit code for
     * `signInWithMagicLinkCode()`.
     *
     * The verifier must still be there on the next request: use `PhpSessionStorage` (the
     * visitor's PHP session). Without it, keep the verifier yourself: pass the `challenge` of
     * `createPkce()` as `codeChallenge` (nothing is stored then) and the `verifier` as
     * `codeVerifier` when the visitor returns.
     *
     * @param array{email: string, redirectUri: string, codeChallenge?: ?string} $input
     * @return array{status: string}
     */
    public static function sendMagicLink(FoxLoginFrontend $fox, array $input): array
    {
        $host = $fox->hostForEmail($input['email']);
        $challenge = (string) ($input['codeChallenge'] ?? '');
        if ($challenge === '') {
            $verifier = self::liveVerifier($fox) ?? Hosted::createPkce()['verifier'];
            $fox->keepValue(self::KEPT, json_encode(['v' => $verifier, 'at' => self::nowMs()], JSON_THROW_ON_ERROR));
            $challenge = Hosted::pkceChallenge($verifier);
        }
        $result = $fox->post(
            '/v1/client/sign_in/magic_link',
            ['email' => $input['email'], 'redirect_uri' => $input['redirectUri'], 'code_challenge' => $challenge],
            $host
        );
        return Support::status($result, 'link_sent');
    }

    /**
     * Signs in with the token of a magic link (`fox_magic`), at the region it names
     * (`fox_region`; left out, the entry host), with the verifier `sendMagicLink()` kept, or
     * `codeVerifier` when your application kept it.
     *
     * Opened by somebody who did not ask for the link, it throws `link_other_browser` (400):
     * nobody is signed in and the link stays usable in the browser that asked.
     *
     * @param array{token: string, region?: ?string, codeVerifier?: ?string} $input
     * @return array{status: 'signed_in', user: User}|array{status: 'mfa_required'|'mfa_setup_required', mfaToken: string, factors?: list<string>}
     */
    public static function signInWithMagicLink(FoxLoginFrontend $fox, array $input): array
    {
        $own = (string) ($input['codeVerifier'] ?? '');
        $verifier = $own !== '' ? $own : self::liveVerifier($fox);
        $region = $input['region'] ?? null;
        $host = is_string($region) && trim($region) !== '' ? $fox->hostOf($region) : $fox->entryHost();
        $body = ['token' => $input['token']];
        if ($verifier !== null) {
            $body['code_verifier'] = $verifier;
        }
        $result = $fox->completeSignIn('/v1/client/sign_in/magic_link/verify', $body, $host);
        if ($own === '') {
            $fox->keepValue(self::KEPT, null);
        }
        return $result;
    }

    /**
     * For an email opened on another device: the six-digit code from the same email, typed into
     * the browser that asked for the link, signs that browser in.
     *
     * Throws `magic_link_not_started` (status 0, nothing is sent) when there is no live verifier
     * and no `codeVerifier` was passed, `invalid_code` for a wrong code and `too_many_wrong_codes`
     * (wait `getRetryAfter()` seconds; the link itself keeps working).
     *
     * @param array{email: string, code: string, codeVerifier?: ?string} $input
     * @return array{status: 'signed_in', user: User}|array{status: 'mfa_required'|'mfa_setup_required', mfaToken: string, factors?: list<string>}
     */
    public static function signInWithMagicLinkCode(FoxLoginFrontend $fox, array $input): array
    {
        $own = (string) ($input['codeVerifier'] ?? '');
        $verifier = $own !== '' ? $own : self::liveVerifier($fox);
        if ($verifier === null) {
            throw new FoxLoginError(
                0,
                'magic_link_not_started',
                'This browser did not ask for a sign-in link, or asked more than 15 minutes ago. Send a new link.'
            );
        }
        $result = $fox->completeSignIn(
            '/v1/client/sign_in/magic_link/code',
            ['email' => $input['email'], 'code' => $input['code'], 'code_verifier' => $verifier],
            $fox->hostForEmail($input['email'])
        );
        if ($own === '') {
            $fox->keepValue(self::KEPT, null);
        }
        return $result;
    }

    /**
     * Call on the page a magic link returns to, with its query parameters (`$_GET`). Returns
     * `null` when they carry no `fox_magic`; otherwise signs in like `signInWithMagicLink()`, at
     * the region in `fox_region`, with the verifier the client kept or `$kept['codeVerifier']`.
     * Opened in another browser than the one that asked, it throws `link_other_browser`: nobody
     * is signed in and the link stays usable.
     *
     * ```php
     * $r = MagicLink::handleMagicLinkRedirect($fox, $_GET);
     * ```
     *
     * @param array<string, mixed> $query
     * @param array{codeVerifier?: ?string} $kept the verifier, when your application kept it
     * @return array{status: 'signed_in', user: User}|array{status: 'mfa_required'|'mfa_setup_required', mfaToken: string, factors?: list<string>}|null
     */
    public static function handleMagicLinkRedirect(FoxLoginFrontend $fox, array $query, array $kept = []): ?array
    {
        $magic = isset($query['fox_magic']) && is_string($query['fox_magic']) ? $query['fox_magic'] : '';
        if ($magic === '') {
            return null;
        }
        $region = isset($query['fox_region']) && is_string($query['fox_region']) ? $query['fox_region'] : null;
        return self::signInWithMagicLink($fox, [
            'token' => $magic,
            'region' => $region,
            'codeVerifier' => $kept['codeVerifier'] ?? null,
        ]);
    }

    /** The kept verifier; null when there is none, it is malformed or 15 minutes have passed. */
    private static function liveVerifier(FoxLoginFrontend $fox): ?string
    {
        $raw = $fox->keptValue(self::KEPT);
        $kept = $raw !== null ? json_decode($raw, true) : null;
        if (!is_array($kept)) {
            return null;
        }
        $verifier = $kept['v'] ?? null;
        $at = $kept['at'] ?? null;
        if (!is_string($verifier) || preg_match('/\A[A-Za-z0-9._~-]{43,128}\z/', $verifier) !== 1) {
            return null;
        }
        if (!is_int($at) && !is_float($at)) {
            return null;
        }
        return self::nowMs() - $at < self::LIFE_MS ? $verifier : null;
    }

    private static function nowMs(): int
    {
        return (int) (microtime(true) * 1000);
    }
}
