<?php

declare(strict_types=1);

namespace FoxLogin\Frontend;

use FoxLogin\User;

/**
 * Magic links: a sign-in link by email, and the page it returns to.
 *
 * A frontend feature unit: static functions that take the core client first. Composer loads
 * this class only when the application calls it.
 *
 * ```php
 * use FoxLogin\Frontend\FoxLoginFrontend;
 * use FoxLogin\Frontend\MagicLink;
 *
 * $fox = new FoxLoginFrontend(['publishableKey' => 'pk_live_eu_...']);
 * MagicLink::sendMagicLink($fox, ['email' => $email, 'redirectUri' => $uri]);
 * ```
 */
final class MagicLink
{
    private function __construct()
    {
    }

    /**
     * Emails a sign-in link. `redirectUri` is your page the link returns to (one of the
     * application's redirect URLs), with `fox_magic` and `fox_region` in the query:
     * `MagicLink::handleMagicLinkRedirect($fox, $_GET)` (or `FoxLogin::handleRedirect()`) signs in
     * there. Always resolves to `['status' => 'link_sent']`.
     *
     * @param array{email: string, redirectUri: string} $input
     * @return array{status: string}
     */
    public static function sendMagicLink(FoxLoginFrontend $fox, array $input): array
    {
        $result = $fox->post(
            '/v1/client/sign_in/magic_link',
            ['email' => $input['email'], 'redirect_uri' => $input['redirectUri']],
            $fox->hostForEmail($input['email'])
        );
        return Support::status($result, 'link_sent');
    }

    /**
     * Signs in with the token of a magic link (`fox_magic`), at the region it names
     * (`fox_region`; left out, the entry host). No state check: the link may be opened in another
     * browser than the one that asked for it.
     *
     * @param array{token: string, region?: ?string} $input
     * @return array{status: 'signed_in', user: User}|array{status: 'mfa_required'|'mfa_setup_required', mfaToken: string, factors?: list<string>}
     */
    public static function signInWithMagicLink(FoxLoginFrontend $fox, array $input): array
    {
        $region = $input['region'] ?? null;
        $host = is_string($region) && trim($region) !== '' ? $fox->hostOf($region) : $fox->entryHost();
        return $fox->completeSignIn('/v1/client/sign_in/magic_link/verify', ['token' => $input['token']], $host);
    }

    /**
     * Call on the page a magic link returns to, with its query parameters (`$_GET`). Returns
     * `null` when they carry no `fox_magic`; otherwise signs in like `signInWithMagicLink()`, at
     * the region in `fox_region`. No state is checked: a link may be opened in another browser
     * than the one that asked for it.
     *
     * ```php
     * $r = MagicLink::handleMagicLinkRedirect($fox, $_GET);
     * ```
     *
     * @param array<string, mixed> $query
     * @return array{status: 'signed_in', user: User}|array{status: 'mfa_required'|'mfa_setup_required', mfaToken: string, factors?: list<string>}|null
     */
    public static function handleMagicLinkRedirect(FoxLoginFrontend $fox, array $query): ?array
    {
        $magic = isset($query['fox_magic']) && is_string($query['fox_magic']) ? $query['fox_magic'] : '';
        if ($magic === '') {
            return null;
        }
        $region = isset($query['fox_region']) && is_string($query['fox_region']) ? $query['fox_region'] : null;
        return self::signInWithMagicLink($fox, ['token' => $magic, 'region' => $region]);
    }
}
