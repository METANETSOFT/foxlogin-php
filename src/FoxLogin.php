<?php

declare(strict_types=1);

namespace FoxLogin;

use FoxLogin\Frontend\FoxLoginFrontend;

/**
 * End-user client with every feature as a method: the frontend core (`FoxLoginFrontend`) plus
 * social sign-in, magic links, passkeys, two-factor, SMS sign-in, hosted pages, invitations and
 * identifier management.
 * Kept for backward compatibility; each method calls the feature unit of the same name in
 * `FoxLogin\Frontend\…`. For the smallest footprint use `FoxLoginFrontend` and only the units
 * you call (Composer then never loads the others).
 *
 * ```php
 * $fox = new FoxLogin(['publishableKey' => 'pk_live_eu_...']);
 * $fox->signUp(['email' => $email, 'password' => $password, 'country' => 'TR']);
 * $fox->verifySignUp(['email' => $email, 'code' => $code]);
 * $token = $fox->getToken(); // send to your backend as Bearer
 * ```
 *
 * Users are stored in their country's region; every call goes to the right region host on its
 * own (sign-up to the country's region, sign-in and codes to the address's region, session calls
 * to the user's region).
 */
final class FoxLogin extends FoxLoginFrontend
{
    /**
     * Starts two-factor setup: returns the secret and an `otpauth://` URL to show as a QR code.
     * For the signed-in user, or with `mfaToken` from `mfa_setup_required` during a sign-in in an
     * application that requires 2FA. Not active until `enableTotp()`.
     *
     * @param array{mfaToken?: string} $input
     * @return array{secret: string, otpauthUrl: string}
     */
    public function setupTotp(array $input = []): array
    {
        return Frontend\Mfa::setupTotp($this, $input);
    }

    /**
     * Turns 2FA on with the first code from the authenticator app. Returns the one-time recovery
     * codes (empty when the application turned them off) — show them once. With `mfaToken` the
     * waiting sign-in finishes too (the session is stored) and `user` is the signed-in user.
     *
     * @param array{code: string, mfaToken?: string} $input
     * @return array{recoveryCodes: list<string>, user: ?User}
     */
    public function enableTotp(array $input): array
    {
        return Frontend\Mfa::enableTotp($this, $input);
    }

    /**
     * Turns 2FA off for the signed-in user; needs a current code (or a recovery code).
     *
     * @param array{code: string} $input
     */
    public function disableTotp(array $input): void
    {
        Frontend\Mfa::disableTotp($this, $input);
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
    public function sendSmsCode(array $input): array
    {
        return Frontend\Sms::sendSmsCode($this, $input);
    }

    /**
     * SMS sign-in, step 2: the code from the SMS signs the user in (or asks for 2FA).
     *
     * @param array{phone: string, code: string} $input
     * @return array{status: 'signed_in', user: User}|array{status: 'mfa_required'|'mfa_setup_required', mfaToken: string}
     */
    public function signInWithSms(array $input): array
    {
        return Frontend\Sms::signInWithSms($this, $input);
    }

    /**
     * The URL that starts Google sign-in; redirect the browser to it. `redirectUri` must be one of
     * the application's redirect URLs. Fox Login picks the Google app itself (its own, or the
     * application's own when set up in the dashboard), so the URL is the same in both modes.
     * Keep `state` in the user's session and compare it on return.
     *
     * @param array{redirectUri: string, state?: string, codeChallenge?: string, country?: string} $input
     */
    public function googleSignInUrl(array $input): string
    {
        return Frontend\Social::googleSignInUrl($this, $input);
    }

    /**
     * The URL that starts sign-in with `provider` (`google`, `microsoft`, `github` or `apple`);
     * redirect the browser to it. The return is handled by `handleRedirect()` the same way for
     * every provider. Any other provider throws `invalid_provider` (status 0,
     * `getDetails()['field'] === 'provider'`).
     *
     * @param array{provider: string, redirectUri: string, state?: string, codeChallenge?: string, country?: string} $input
     */
    public function oauthSignInUrl(array $input): string
    {
        return Frontend\Social::oauthSignInUrl($this, $input);
    }

    /**
     * Call on the redirect URI with its query parameters (`$_GET`), for every provider and for
     * magic links. Returns `null` when they are not a Fox Login return; a magic link
     * (`fox_magic`) signs in with the verifier `sendMagicLink()` kept, not with the state
     * (`link_other_browser` in another browser than the one that asked; when your application
     * kept the verifier itself, call `Frontend\MagicLink::handleMagicLinkRedirect()` with it);
     * otherwise signs in (`signed_in` / `mfa_required` /
     * `mfa_setup_required`, the code is exchanged at `fox_region`), or, for a new user, asks
     * first: `country_required` (the country) or `profile_required` (the application's required
     * fields in `fields`, plus the country when `country` is null). Then call
     * `completeGoogleSignUp()`. Throws `FoxLoginError` with the code from `fox_error` when the
     * sign-in did not finish, and `invalid_state` when `$expectedState` (the state you kept in
     * the user's session) is given and does not match.
     *
     * ```php
     * $r = $fox->handleRedirect($_GET, $_SESSION['fox_state'] ?? null);
     * ```
     *
     * @param array<string, mixed> $query
     * @return array{status: 'signed_in', user: User}|array{status: 'mfa_required'|'mfa_setup_required', mfaToken: string}|array{status: 'country_required', ticket: string}|array{status: 'profile_required', ticket: string, fields: list<string>, country: ?string}|null
     */
    public function handleRedirect(array $query, ?string $expectedState = null, ?string $codeVerifier = null): ?array
    {
        return Frontend\MagicLink::handleMagicLinkRedirect($this, $query)
            ?? Frontend\Social::handleRedirect($this, $query, $expectedState, $codeVerifier);
    }

    /**
     * On the redirect URI: exchanges the `fox_code` query parameter for a session; returns
     * `signed_in` or `mfa_required` like `signIn()`. When the return carries
     * `fox_status=country_required` and `fox_ticket` instead, ask the user's country and call
     * `completeGoogleSignUp()`; `fox_error` means the sign-in did not finish.
     *
     * Pass the `fox_region` query parameter as `$region`: the code was issued by the user's region,
     * which may not be the entry one.
     *
     * ```php
     * $fox->exchangeGoogleCode($_GET['fox_code'], $_GET['fox_region'] ?? null);
     * ```
     *
     * @return array{status: 'signed_in', user: User}|array{status: 'mfa_required'|'mfa_setup_required', mfaToken: string}
     */
    public function exchangeGoogleCode(string $code, ?string $region = null, ?string $codeVerifier = null): array
    {
        return Frontend\Social::exchangeGoogleCode($this, $code, $region, $codeVerifier);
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
    public function completeGoogleSignUp(array $input): array
    {
        return Frontend\Social::completeGoogleSignUp($this, $input);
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
    public function stepUp(array $input): array
    {
        return Frontend\Mfa::stepUp($this, $input);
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
    public function lookupInvitation(array $input): array
    {
        return Frontend\Invitations::lookupInvitation($this, $input);
    }

    /**
     * Accepts an invitation: creates the account (the email is already verified) and signs in.
     * `password` when the invitation asks for one. A malformed profile phone throws
     * `invalid_field` (status 0) before anything is sent.
     *
     * @param array{token: string, password?: string, name?: string, profile?: array<string, mixed>} $input
     * @return array{status: 'signed_in', user: User}|array{status: 'mfa_required'|'mfa_setup_required', mfaToken: string, factors?: list<string>}
     */
    public function acceptInvitation(array $input): array
    {
        return Frontend\Invitations::acceptInvitation($this, $input);
    }


    /**
     * Emails a sign-in link. `redirectUri` is your page the link returns to (one of the
     * application's redirect URLs), with `fox_magic` and `fox_region` in the query:
     * `handleRedirect($_GET)` signs in there. Always resolves to `['status' => 'link_sent']`.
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
    public function sendMagicLink(array $input): array
    {
        return Frontend\MagicLink::sendMagicLink($this, $input);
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
    public function signInWithMagicLink(array $input): array
    {
        return Frontend\MagicLink::signInWithMagicLink($this, $input);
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
    public function signInWithMagicLinkCode(array $input): array
    {
        return Frontend\MagicLink::signInWithMagicLinkCode($this, $input);
    }


    /**
     * Texts the code during a sign-in that returned `mfa_required` with `sms` in its `factors`.
     * Then call `verifyMfa(['mfaToken' => ..., 'code' => ..., 'factor' => 'sms'])`.
     *
     * @param array{mfaToken: string} $input
     * @return array{status: string}
     */
    public function sendMfaSmsCode(array $input): array
    {
        return Frontend\Mfa::sendMfaSmsCode($this, $input);
    }

    /**
     * Starts SMS two-factor setup: texts a code to `phone`. For the signed-in user, or with the
     * `mfaToken` of `mfa_setup_required`. A malformed number throws `invalid_field` (status 0)
     * before anything is sent.
     *
     * @param array{phone: string, mfaToken?: string} $input
     * @return array{status: string}
     */
    public function setupSmsMfa(array $input): array
    {
        return Frontend\Mfa::setupSmsMfa($this, $input);
    }

    /**
     * Turns SMS two-factor on with the texted code. With `mfaToken` the waiting sign-in finishes
     * too (the session is stored) and `user` is the signed-in user.
     *
     * @param array{code: string, mfaToken?: string} $input
     * @return array{phone: string, user: ?User}
     */
    public function enableSmsMfa(array $input): array
    {
        return Frontend\Mfa::enableSmsMfa($this, $input);
    }

    /**
     * Texts a code to the signed-in user's two-factor phone (to remove the factor, or for
     * `stepUp()`).
     *
     * @return array{status: string}
     */
    public function sendSmsMfaCode(): array
    {
        return Frontend\Mfa::sendSmsMfaCode($this);
    }

    /**
     * Turns SMS two-factor off for the signed-in user; needs a current code.
     *
     * @param array{code: string} $input
     */
    public function removeSmsMfa(array $input): void
    {
        Frontend\Mfa::removeSmsMfa($this, $input);
    }

    /**
     * Step 1 of the signed-in user adding a passkey: the creation options.
     *
     * @return array{passkeyToken: string, options: array<string, mixed>, expiresIn: int}
     */
    public function startPasskeyRegistration(): array
    {
        return Frontend\Passkeys::startPasskeyRegistration($this);
    }

    /**
     * Step 2: the authenticator's answer. Without `name` the server names the passkey.
     *
     * @param array{passkeyToken: string, credential: array<string, mixed>|string, name?: string} $input
     * @return array{id: string, name: string, backedUp: bool, createdAt: ?string, lastUsedAt: ?string}
     */
    public function finishPasskeyRegistration(array $input): array
    {
        return Frontend\Passkeys::finishPasskeyRegistration($this, $input);
    }

    /**
     * The signed-in user's passkeys.
     *
     * @return list<array{id: string, name: string, backedUp: bool, createdAt: ?string, lastUsedAt: ?string}>
     */
    public function listPasskeys(): array
    {
        return Frontend\Passkeys::listPasskeys($this);
    }

    /**
     * Renames one of the signed-in user's passkeys.
     *
     * @param array{id: string, name: string} $input
     * @return array{id: string, name: string, backedUp: bool, createdAt: ?string, lastUsedAt: ?string}
     */
    public function renamePasskey(array $input): array
    {
        return Frontend\Passkeys::renamePasskey($this, $input);
    }

    /**
     * Removes one of the signed-in user's passkeys.
     *
     * @param array{id: string} $input
     */
    public function deletePasskey(array $input): void
    {
        Frontend\Passkeys::deletePasskey($this, $input);
    }

    /**
     * Starts a sign-in with a passkey, with no email typed: the request options.
     *
     * @return array{passkeyToken: string, options: array<string, mixed>, expiresIn: int}
     */
    public function startPasskeySignIn(): array
    {
        return Frontend\Passkeys::startPasskeySignIn($this);
    }

    /**
     * Sends the authenticator's answer and signs the user in.
     *
     * @param array{passkeyToken: string, credential: array<string, mixed>|string} $input
     * @return array{status: 'signed_in', user: User}|array{status: 'mfa_required'|'mfa_setup_required', mfaToken: string, factors?: list<string>}
     */
    public function finishPasskeySignIn(array $input): array
    {
        return Frontend\Passkeys::finishPasskeySignIn($this, $input);
    }

    /**
     * The request options for the user's passkey during a sign-in that returned `mfa_required`
     * with `passkey` in its `factors`.
     *
     * @param array{mfaToken: string} $input
     * @return array{passkeyToken: string, options: array<string, mixed>, expiresIn: int}
     */
    public function startPasskeyMfa(array $input): array
    {
        return Frontend\Passkeys::startPasskeyMfa($this, $input);
    }

    /**
     * Uses the passkey as the second factor: finishes the sign-in, stores the session and
     * returns the user.
     *
     * @param array{mfaToken: string, passkeyToken: string, credential: array<string, mixed>|string} $input
     */
    public function finishPasskeyMfa(array $input): User
    {
        return Frontend\Passkeys::finishPasskeyMfa($this, $input);
    }


    /**
     * A random PKCE code verifier (43 characters) and its S256 challenge, for the hosted pages
     * and for magic links. Keep `verifier` (in the user's PHP session) until the return.
     *
     * @return array{verifier: string, challenge: string}
     */
    public static function createPkce(): array
    {
        return Frontend\Hosted::createPkce();
    }

    /**
     * The URL of a page Fox Login hosts for the application; redirect the browser to it. `page`
     * is `sign-in` (default), `sign-up` or `reset-password`; `locale` `en`, `tr` or `de`. Keep
     * `state` (required) and the PKCE verifier; the page returns to `redirectUri` with `code`,
     * `state` and `fox_region` for `handleHostedRedirect()`.
     *
     * @param array{redirectUri: string, state: string, codeChallenge: string, page?: string, locale?: string} $input
     */
    public function hostedSignInUrl(array $input): string
    {
        return Frontend\Hosted::hostedSignInUrl($this, $input);
    }

    /**
     * Exchanges the code a hosted page returned for a session, at the region in `fox_region`
     * (`region`; left out, the entry host). A refused code is `invalid_grant` (400) with
     * `getDetails()['reason']`.
     *
     * @param array{code: string, codeVerifier: string, redirectUri: string, region?: ?string} $input
     * @return array{status: 'signed_in', user: User}|array{status: 'mfa_required'|'mfa_setup_required', mfaToken: string, factors?: list<string>}
     */
    public function exchangeHostedCode(array $input): array
    {
        return Frontend\Hosted::exchangeHostedCode($this, $input);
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
    public function handleHostedRedirect(array $query, array $kept): ?array
    {
        return Frontend\Hosted::handleHostedRedirect($this, $query, $kept);
    }

    /**
     * The URL of the hosted sign-out page for the current session, at the user's region; null
     * when nobody is signed in or the stored session has no id (stored before 0.10.0).
     *
     * @param array{redirectUri: string, state?: string, locale?: string} $input
     */
    public function hostedSignOutUrl(array $input): ?string
    {
        return Frontend\Hosted::hostedSignOutUrl($this, $input);
    }


    /**
     * The signed-in user's identifiers, strong factors and whether they are frozen.
     *
     * @return array{identifiers: list<Identifier>, factors: array<string, bool>, frozen: bool}
     */
    public function listIdentifiers(): array
    {
        return Frontend\Identifiers::listIdentifiers($this);
    }

    /**
     * Starts adding, changing or deleting an identifier (see `Frontend\Identifiers`).
     *
     * @param array{action: 'add'|'change'|'delete', kind: 'email'|'phone'|'username', identifierId?: string, value?: string} $input
     * @return array{id: string, action: string, kind: string, steps: list<array{step: string, done: bool}>, factors: list<string>, expiresAt: ?string}
     */
    public function startIdentifierChange(array $input): array
    {
        return Frontend\Identifiers::startIdentifierChange($this, $input);
    }

    /**
     * The code sent to the value being changed (the legacy `old_code` step).
     *
     * @deprecated Only identifier changes started before 2026-12-15 carry an `old_code` step;
     *             new changes run `factor` then `new_code` (email, phone) or `factor` only.
     *
     * @return array{id: string, action: string, kind: string, steps: list<array{step: string, done: bool}>, factors: list<string>, expiresAt: ?string}
     */
    public function submitOldCode(string $changeId, string $code): array
    {
        return Frontend\Identifiers::submitOldCode($this, $changeId, $code);
    }

    /**
     * Passkey request options for the change's factor step.
     *
     * @return array{passkeyToken: string, options: array<string, mixed>}
     */
    public function passkeyOptionsForChange(string $changeId): array
    {
        return Frontend\Identifiers::passkeyOptionsForChange($this, $changeId);
    }

    /**
     * The change's factor step: `totp`, `recoveryCode`, or `passkeyToken` + `credential`.
     *
     * @param array{totp?: string, recoveryCode?: string, passkeyToken?: string, credential?: array<string, mixed>|string} $factor
     * @return array{id: string, action: string, kind: string, steps: list<array{step: string, done: bool}>, factors: list<string>, expiresAt: ?string}
     */
    public function submitFactor(string $changeId, array $factor): array
    {
        return Frontend\Identifiers::submitFactor($this, $changeId, $factor);
    }

    /**
     * Applies the change with the code sent to the new value.
     *
     * @param array{code?: string} $input
     * @return array{user: ?User, identifiers: list<Identifier>}
     */
    public function confirmIdentifierChange(string $changeId, array $input = []): array
    {
        return Frontend\Identifiers::confirmIdentifierChange($this, $changeId, $input);
    }

    /**
     * Sends the change's current code again.
     *
     * @return array{status: string}
     */
    public function resendIdentifierChangeCode(string $changeId): array
    {
        return Frontend\Identifiers::resendIdentifierChangeCode($this, $changeId);
    }

    /** Cancels a change that is not applied yet. */
    public function cancelIdentifierChange(string $changeId): void
    {
        Frontend\Identifiers::cancelIdentifierChange($this, $changeId);
    }

    /**
     * Makes a verified extra identifier the primary one of its kind.
     *
     * @return array{user: ?User, identifiers: list<Identifier>}
     */
    public function makeIdentifierPrimary(string $identifierId): array
    {
        return Frontend\Identifiers::makeIdentifierPrimary($this, $identifierId);
    }

    /**
     * "This wasn't me", with the token of the change notice's link: freezes the identifiers.
     *
     * @param array{token: string} $input
     * @return array<string, mixed>
     */
    public function disputeIdentifierChange(array $input): array
    {
        return Frontend\Identifiers::disputeIdentifierChange($this, $input);
    }

    /**
     * Undoes a disputed change with a strong factor enrolled before it.
     *
     * @param array{totp?: string, recoveryCode?: string, passkeyToken?: string, credential?: array<string, mixed>|string} $factor
     * @return array{user: ?User, identifiers: list<Identifier>}
     */
    public function restoreIdentifierDispute(string $disputeId, array $factor): array
    {
        return Frontend\Identifiers::restoreIdentifierDispute($this, $disputeId, $factor);
    }
}
