# Changelog

## Unreleased

**Security: social sign-in checks `state` and uses PKCE** (fox-operations#4043, #3966).

- `googleSignInUrl` / `oauthSignInUrl` always send `state` and an S256 `code_challenge`. The SDK
  makes them (or takes your `state`), keeps them 15 minutes in the client's storage, and
  `handleRedirect` checks `state` and sends the verifier.
- **Behaviour change:** a provider return that cannot be checked throws `invalid_state`. If the
  storage of the callback request is not the one that built the URL, keep `state` yourself and
  pass it.
- Web backends: new `codeChallenge` input (pass `state` with it) and `$codeVerifier` argument of
  `handleRedirect` and `exchangeGoogleCode`. Make the pair with `FoxLogin::createPkce()`.

## 1.12.1 — 24 December 2026

**Fixed: magic-link sign-in.** In 1.12.0 and earlier `sendMagicLink()` failed with
`400 invalid_code_challenge`, so nobody could sign in with a magic link. Fox Login ties a link to
the browser that asked for it (PKCE, S256), and this SDK did not send the PKCE values. Now it does.
Nothing breaks: existing calls keep their form.

- `sendMagicLink()` makes a verifier, keeps it in the client's `storage` for 15 minutes
  (`<session key>:magic`) and sends its challenge. `signInWithMagicLink()`,
  `MagicLink::handleMagicLinkRedirect()` and `FoxLogin::handleRedirect()` send the verifier and
  remove it after the sign-in. The verifier has to survive until the link comes back: use
  `PhpSessionStorage`, or keep it yourself (next point). See "Magic links" in the README.
- New optional values for applications that keep the verifier themselves: `codeChallenge` of
  `sendMagicLink()`, `codeVerifier` of `signInWithMagicLink()` and `signInWithMagicLinkCode()`,
  and a third argument `['codeVerifier' => …]` of `MagicLink::handleMagicLinkRedirect()`. Make the
  pair with `FoxLogin::createPkce()`.
- New `signInWithMagicLinkCode(['email' => …, 'code' => …])`: the six-digit code from the same
  email, for a link opened on another device. Throws `magic_link_not_started` when this visitor
  did not ask for a link in the last 15 minutes.
- A link opened in another browser throws `link_other_browser`: nobody is signed in and the link
  stays usable. The documentation said such a link would sign in; it does not.

## 1.12.0 — 16 December 2026

First stable release. Same API as 0.12.0; from now on we follow semantic versioning (breaking
changes only in a new major version).

## 0.12.0 — 16 December 2026

Stable release of SDK contract 0.11 plus everything below. In short:

- **Security (breaking):** `TokenVerifier::verifyToken()` requires the application id / audience by default (fox-operations#3960); opt out only for
  deliberate multi-application backends.
- **Flexible sign-in identifiers:** email, phone (E.164) or username; email may be absent;
  sign-ins may answer `requirements`; identifier management and new error codes.
- **Identifier changes** need a strong second factor (`identifier_change_2fa_required`); the
  `old_code` step is deprecated.
- **Guest sign-up removed:** guests are ordinary username accounts your server creates.
- **`updateApplication()`** carries every application setting, including the security settings.
- **Framework integrations:** Laravel and Symfony, as opt-in modules.
- **Region from new user ids:** user ids that name the server that made them (`usr_eu1_…`,
  `usr_tr2_…`) route to that server's region, like the older `usr_eu_…` ids.
- **Releases:** a merge to `main` tags `v<version>` and publishes the GitHub Release
  automatically; work lands on the `staging` branch first.

### User ids with a server number

- The region of a signed-in account is read from its user id when neither the user's `region`
  nor the token's `rgn` claim names it. Ids now carry the number of the server that created
  the user (`usr_eu1_…`); both `usr_eu1_…` and the older `usr_eu_…` give `EU`. Malformed
  numbers (`usr_eu0_…`, `usr_eu01_…`) name no region.

### Application update carries every setting

- `updateApplication()` documents every setting (`password`, `lockout`, `session`,
  `block_disposable_email`, `allowed_origins`, …) and accepts their camelCase spellings
  (`blockDisposableEmail`, `allowedOrigins`, `passwordReset`, `signInRedirects`, `signUp`,
  `userFields`, `tokenAlg`, `redirectUrls`, `countryRestriction`) as well as `signIn`.

### Guest accounts removed

Fox Login no longer has a special guest-account system (`POST /v1/client/sign_up/guest`, the
app setting and the `guest_disabled` / `guest_name_unavailable` errors are gone).

- Removed `signUpAsGuest()`, `AppConfig::guestEnabled()` and the `guest` key of
  `AppConfig::$identifiers` (an extra `guest` key from older servers is ignored), and
  `FoxLoginError::GUEST_DISABLED`.
- Guests are now ordinary username accounts that **your server** creates with the secret key:
  `$server->createUser($appId, ['username' => $name, 'password' => $pw, 'country' => 'TR'])`
  (no email or phone). The app then signs in with username and password.
- `Identifier::$source` can still be `guest` on accounts made before.

### Identifier changes need a strong second factor, not a code to the old value

- New `FoxLoginError::IDENTIFIER_CHANGE_2FA_REQUIRED` (`identifier_change_2fa_required`):
  `updateProfile()` that would change email, phone or username now throws `409
  identifier_change_2fa_required` (was `identifier_change_required`) with `details` `field`,
  `factors` (strong factors the account has; empty: set one up first) and `steps`
  (`['factor', 'new_code']`). `identifier_change_required` stays the Management API code
  (`updateUser()`); the application owner changes identifiers directly with
  `addUserIdentifier()` / `updateUserIdentifier()` / `deleteUserIdentifier()` (no codes, no 2FA).
- Identifier changes run `factor` then `new_code` (email, phone) or `factor` only (delete,
  username); no code is sent to the old value.
- **Deprecated:** `submitOldCode()` (`FoxLogin` and `Frontend\Identifiers`) keeps working, but
  only changes started before 2026-12-15 carry a legacy `old_code` step.

### Added: Laravel and Symfony integrations

- `FoxLogin\Laravel\FoxLoginServiceProvider` (package auto-discovery): the `foxlogin` config
  (publish tag `foxlogin-config`), route middleware `foxlogin.auth`, `foxlogin.optional`,
  `foxlogin.label:<key>,<values…>` and `foxlogin.fresh:<seconds>[,mfa]`, and
  `$request->foxUser()`.
- `FoxLogin\Symfony\FoxLoginBundle` with `FoxLoginAuthenticator` (stateless firewall
  authenticator and entry point; roles from the `role` label), `FoxLoginUser` and
  `JsonAccessDeniedHandler`.
- `FoxLogin\Server\RequestAuth`: framework-neutral token reading (Bearer header, then the
  `foxlogin_token` cookie), verification and label checks, used by both.
- Errors are answered as `{"error": {"code", "message"}}`: `401 signed_out` / `invalid_token`,
  `403 forbidden` / `requirements_pending` / `step_up_required`.
- Laravel and Symfony are not dependencies: they are in `suggest` and `require-dev` only, and the
  classes of these namespaces are loaded only by apps that use them.

### Security fix (fox-operations#3960): mandatory application id / audience

- `TokenVerifier::verifyToken()` now requires the `applicationId` option by default. Every
  application in a region signs session tokens with the same region key, so a valid signature
  alone never proved which application issued a token; a backend that forgot to check `app`
  could accept any tenant's token, including one an attacker signed up for free and set
  `labels = ["role" => "admin"]` or a victim's `email`/`email_verified` on. Omitting
  `applicationId` now throws `FoxLoginError` `missing_application_id` (401) instead of silently
  verifying. Pass `multiApp: true` to opt out explicitly for a backend that deliberately serves
  more than one of your own applications and checks the audience itself.
- `SessionClaims` gains `aud`, the application the token was issued for, and
  `audienceOrApp()`, which falls back to the legacy `app` claim for tokens signed before `aud`
  existed, so existing tokens keep verifying once `applicationId` is passed.

- Two entry points, frontend and server. `FoxLogin\Frontend\FoxLoginFrontend` is the core
  client (configuration, sign-up incl. steps, password and email-code sign-in, password reset,
  `verifyMfa()`, tokens, profile, own sessions, sign-out, locate / availability / IP check,
  discovery requests). Features are classes of static functions that take the client first,
  loaded by Composer only when used: `FoxLogin\Frontend\Social`, `MagicLink`, `Passkeys`,
  `Mfa`, `Sms`, `Hosted`, `Invitations`. `Social::handleRedirect()` handles social returns
  only; the new `MagicLink::handleMagicLinkRedirect()` handles magic links.
- `FoxLogin\Server\FoxLoginServer` (Management API) and `FoxLogin\Server\TokenVerifier` are
  the server entry point. `FoxLogin\FoxLoginAdmin` and `FoxLogin\TokenVerifier` keep working
  as subclasses of them.
- `FoxLogin\FoxLogin` keeps its whole API (now `FoxLoginFrontend` plus every feature as a
  method; `handleRedirect()` still handles social and magic-link returns).
- `FOXLOGIN_BASE_URL` environment variable: the deployment root (e.g.
  `https://api-staging.foxlogin.app`) where the discovery document is read, for `FoxLogin`,
  `FoxLoginAdmin` and `TokenVerifier::verifyToken`. Explicit `baseUrl` / `discoveryUrl`
  options win; then the variable; then the built-in hosts.

- Flexible sign-in identifiers (email, phone, username; the email may be absent):
  - New `FoxLogin\Identifier` value object. `User` gains `phone`, `phoneVerified`, `username`,
    `identifiers`, `frozen`, `identifierChange` and `displayIdentifier()`.
  - `SessionClaims` gains `phoneNumber`, `phoneNumberVerified`, `preferredUsername` and `req`
    (with `hasRequirements()`).
  - `AppConfig::$identifiers` (`email` / `phone` / `username` modes,
    `default_calling_code`) with `identifierMode()`, `defaultCallingCode()`.
    Field mode `on` is read as `optional`. Custom fields carry `off_since`
    (`customFieldOffSince()`).
  - `signUp()` takes `email`, `phone` and/or `username` (at least one) and returns
    `verification_sent` with its `channel`, or signs in at once for a username only.
    `verifySignUp()` and the sign-up steps (`startSignUp`, `checkSignUpCode`,
    `completeSignUp`) take `email`, `phone` or `identifier`.
  - `sendSignInCode(['identifier'])` and the new `verifySignInCode()` use
    `/v1/client/sign_in/code`. `startPasswordReset()` / `confirmPasswordReset()` and
    `locate()` take `identifier`. New `hostForIdentifier()`.
  - Sign-in status `requirements`: the restricted token is kept apart from the session (it is
    stored in the session storage). It is used only by the profile and identifier calls. New
    `pendingRequirements()`, `requirementsToken()` and `completeRequirements()`.
  - Identifier management (`FoxLogin\Frontend\Identifiers`, also on `FoxLogin`):
    - `listIdentifiers`, `startIdentifierChange`, `submitOldCode`, `passkeyOptionsForChange`
    - `submitFactor`, `confirmIdentifierChange`, `resendIdentifierChangeCode`,
      `cancelIdentifierChange`
    - `makeIdentifierPrimary`, `disputeIdentifierChange`, `restoreIdentifierDispute`
  - Server:
    - `createUser()` takes `email` / `phone` / `username`, `emailVerified` and
      `phoneVerified`.
    - New `updateUser()`, `listUsers()` (filters incl. `emailVerified` / `phoneVerified`) and
      `setLabels()`.
    - New identifier calls: `listUserIdentifiers()`, `addUserIdentifier()`,
      `updateUserIdentifier()` and `deleteUserIdentifier()`. They return `applied`, or
      `approval_requested` on 202. New `unfreezeUser()`.
    - New `verifyLink()` (`POST /v1/links/verify`).
  - New `FoxLoginError` constants for the identifier error codes (`strong_factor_required`,
    `link_stale`, `requirements_pending`, `invalid_phone`, ...) and `FoxLoginError::is()`.
  - README: new sections on flexible identifiers and on server identifiers / labels / links,
    including the "Let users choose a label" recipe.

### Breaking changes

- `User::$email` is `?string`: users without an email exist.
- `signUp()` no longer accepts `labels`: it throws `labels_not_allowed` before sending. Set
  labels from your backend with `setLabels()`. The email is optional; one identifier is
  required (`missing_identifier`).
- `TokenVerifier::verifyToken()` and the server's remote `verifyToken()` refuse tokens with a
  non-empty `req` claim: `403 requirements_pending`.
- Sign-in results may have status `requirements`. `verifyMfa()` / `finishMfa()` throw
  `requirements_pending` when the second step ends there.
- A refresh that answers `requirements` signs the session out and keeps the restricted token
  apart.
- `createUser()` sends `email_verified` only with an email, and `phone_verified` only with a
  phone. Without any identifier it throws `missing_identifier`.
- `JsonClient::request()` accepts `array|\stdClass|null` as the body.
- The server dropped `label_groups` from app info. `AppConfig` never exposed it, so code using
  the SDK does not change.

## 0.11.0-beta.1 — 2026-12-13

Pre-release for SDK contract 0.11. Versions come from git tags: the owner tags `v0.11.0-beta.1`.

- `signIn(['identifier', 'password'])`: the email, or the username where the application's
  `sign_in.username` is on (body `{identifier, password}`). `signIn(['email', 'password'])`
  keeps working. An identifier without `@` is located as a username first when username
  sign-in is on, so the request goes to the account's region.
- New `locate(['username' | 'email' | 'phone'])` → `['region', 'host']`.
- `AppConfig::$signIn` carries `username`; new `AppConfig::usernameSignIn()`.
- `FoxLoginAdmin::verifyToken($appId, $token)` → `POST /v1/applications/{appId}/tokens/verify`
  (`['valid' => true, 'alg', 'claims' => SessionClaims]`): Fox Login checks the token, for
  ML-DSA-44 tokens PHP cannot verify locally. Server only (refused with
  `403 secret_key_in_browser` from a browser); local `TokenVerifier::verifyToken()` stays the
  default and still fails closed on ML-DSA-44, now naming this fallback in its message.
- `createApplication([..., 'tokenAlg' => 'EdDSA' | 'ML-DSA-44'])` (also `token_alg`).
- New `FoxLoginAdmin::updateApplication($appId, $input)` (`PATCH /v1/applications/{appId}`),
  e.g. `['sign_in' => ['username' => true]]` (`400 username_field_off` without the username field).
- New `FoxLoginAdmin::createClaimLink()` (`POST /v1/claim-link`, organization key): the claim URL
  of an organization an AI agent opened over MCP (`409 already_claimed`, `404 not_agent_account`).
- Built-in discovery operations `applications.update`, `applications.tokens.verify` and
  `organization.claim_link`.
- New error codes pass through as `FoxLoginError` codes: `required_after_users`,
  `username_field_off`, `secret_key_in_browser`, `already_claimed`, `not_agent_account`,
  `claim_not_found`, `agent_sign_ups_closed`.
- README: AI agents can start with the MCP server at `https://api.foxlogin.app/mcp` (tool
  `create_account`, no key).

- Hosts and paths come from the discovery document (`GET /.well-known/foxlogin-configuration`):
  region hosts, the management API, the key sets (`jwks_uris`), the issuer and the method, path
  and server of every operation. A region or path added after this release is used without an
  update. The document is cached for its `max-age` (memory; `FoxLogin` also keeps it in the
  session storage), revalidated with `If-None-Match`, and on failure the last good copy, then
  the built-in hosts and paths are used; a failed read is retried after 60 s. Discovery never
  fails a sign-in by itself.
- A document is used only if every host in it is `https` under `foxlogin.app`; otherwise it is
  ignored and the last good copy stays. New options `discoveryUrl` and `allowedHosts` on
  `FoxLogin`, `FoxLoginAdmin` and `TokenVerifier::verifyToken`; `baseUrl` trusts its own host.
  `http` only for `localhost`, `127.0.0.1` and `::1`, and only when allowed.
- Calls after sign-in still go to the account's region, now with that region's host from the
  document (a region the package does not know works too).
- New `request($operation, ['params', 'query', 'body'])` on `FoxLogin` and `FoxLoginAdmin` for
  any operation by name; `FoxLogin::operationUrl()`; `getDiscovery()` on both. Typed methods and
  URL builders resolve through the same document.
- `verifyToken` checks `iss` against the document's issuer (new `issuer` option overrides); an
  unknown `kid` reads the document again at most every 30 s, then the key sets.

## 0.10.0-beta.1 — 2026-12-10

Pre-release for SDK contract 0.10. Versions come from git tags: the owner tags `v0.10.0-beta.1`.

- Calls after sign-in go to the account's region: refresh, sign-out, profile, two-factor
  setup, step-up, passkeys and SMS go to the host of the region the account lives in (the
  user's `region`, else the token's `rgn`, else the `usr_<region>_` id), whichever host the
  sign-in went to. Before, a stored session could keep the entry host (EU) for an account in
  TR and those calls were refused (`401 invalid_token`; a refused refresh signed out), and
  with a `baseUrl` override an account of the entry region was sent to the public host. A
  `409 wrong_region` on such a call is followed once and its host remembered. New
  `accountHost()`: that host, for your own calls with the access token.
- Token verification: EdDSA and ML-DSA-44 (RFC 9964, JWK `kty: "AKP"`) keys in one JWKS; the
  key is chosen by `kid` and the token's `alg` must be that key's algorithm; tokens without
  `kid`, with `crit` or `b64` are refused; `nbf` and a non-empty `sub` are checked. New
  `algorithm` option pins the application's algorithm (`invalid_option` for anything other than
  `EdDSA` / `ML-DSA-44`); `Application::$tokenAlg`. The JWKS is cached for an hour and an unknown
  `kid` refetches it at most every 30 s; a failing JWKS endpoint throws `jwks_fetch_failed`
  (status = HTTP status or 0, retryable on 5xx and network errors). The `keys` option takes a
  JWKS too. **ML-DSA-44 tokens fail closed** (`invalid_token`): there is no maintained PHP
  implementation of ML-DSA.
- `SessionClaims` gains `amr`, `authTime`, `mfa`, `mfaTime`, `email`, `emailVerified`;
  `TokenVerifier::requireFreshAuth($claims, ['maxAge', 'mfa', 'mfaMaxAge'])` throws
  `step_up_required` (403, `details.factor` `password` or `mfa`).
- Client: sign-up in steps (`startSignUp`, `checkSignUpCode`, `completeSignUp`); password reset
  by link (`startPasswordReset` takes `redirectUrl`, `checkPasswordResetLink`,
  `confirmPasswordResetLink`); `stepUp`; invitations (`lookupInvitation`, `acceptInvitation`);
  `oauthSignInUrl` for Google, Microsoft, GitHub and Apple (`invalid_provider` otherwise);
  magic links (`sendMagicLink`, `signInWithMagicLink`, `handleRedirect` reads `fox_magic`);
  SMS two-factor (`sendMfaSmsCode`, `verifyMfa` takes `factor`, `setupSmsMfa`, `enableSmsMfa`,
  `sendSmsMfaCode`, `removeSmsMfa`); passkeys (registration, list, rename, delete, sign-in and
  second factor); hosted pages (`createPkce`, `hostedSignInUrl`, `exchangeHostedCode`,
  `handleHostedRedirect`, `hostedSignOutUrl`). `mfa_required` / `mfa_setup_required` results
  carry `factors` when the server sends them; the stored session keeps its `session_id`.
  `handleRedirect` errors read "The sign-in did not finish (…)." and are not retryable for
  `access_denied` and `email_not_verified`.
- `AppConfig` gains `signUp`, `passwordReset`, `passkeys` and the `magic_link` sign-in method.
- Management: `batchUsers`, `listUserPasskeys`, `deleteUserPasskey`, invitations
  (`createInvitation`, `bulkInvitations`, `listInvitations`, `getInvitation`,
  `revokeInvitation`, `resendInvitation`) and providers (`listProviders`, `getProvider`,
  `updateProvider`); new `Invitation` and `SocialProvider` classes.
- **Labels are a string or a list of strings.** `User::$labels`, `Invitation::$labels`,
  `SessionClaims::$labels`, the `labels` of `lookupInvitation()` and the `labels` input of
  `createUser`, `createInvitation` and `bulkInvitations` are documented as
  `array<string, string|list<string>>` (they said `array<string, string>`). The server sends a
  list for a label group with `selection: multiple`. Documentation types only: the values were
  always passed through as received. A static analyser now asks for an `is_string()` check
  before a label is used as a string.

## 0.9.1 — 2026-12-04

- Published on Packagist (`composer require metanetsoft/foxlogin`); versions come from git tags, so
  `composer.json` no longer carries a `version` field.

## 0.9.0 — 2026-12-04

Brings the PHP SDK up to the JavaScript SDK 0.7.0–0.9.0.

- Two-factor: `setupTotp()`, `enableTotp(['code' => ...])`, `disableTotp(['code' => ...])`.
  Sign-in can return `mfa_setup_required` (application policy "required");
  `setupTotp(['mfaToken' => ...])` and `enableTotp(['code' => ..., 'mfaToken' => ...])` then
  finish the sign-in and store the session. `recoveryCodes` is empty when the application
  turned them off.
- Google: new `handleRedirect($_GET, $expectedState)` (checks the state, reports `fox_error`,
  exchanges `fox_code` at `fox_region`) returns `country_required` or `profile_required` with
  `fields` and `country`. `completeGoogleSignUp` takes `profile`, `country` is optional, and a
  malformed profile phone is rejected before sending (`invalid_field`).
- `checkIp()`: the visitor's IP country and whether the application allows sign-up and sign-in
  from there. The server refuses with `ip_country_not_allowed` (403).
- `sendSmsCode(['phone' => ...])` and `signInWithSms(['phone' => ..., 'code' => ...])`:
  passwordless sign-in with an SMS code, sent to the region of the user with that phone number.

## 0.6.0 — 2026-12-04

This release also brings the JavaScript SDK's 0.5.0 changes (there was no PHP 0.5.0).

- Multi-region: users are stored in their country's region. `signUp` sends to the region of
  `country` (and retries once at the region named by a `wrong_region` answer); `signIn`, email
  codes and password reset ask `/v1/client/locate` first; refresh, sign-out, 2FA and profile
  calls go to the session's region; `exchangeGoogleCode($code, $region)` takes `fox_region`.
  New `regionForCountry($country)`, the `regionHosts` option and `AppConfig::$regions`;
  `getAppConfig()` is cached per instance.
- `Validate::isValidEmail`, `Validate::isValidPhone`, `Validate::normalizePhone`,
  `Validate::isValidUsername` (international phone numbers with the country code) and
  `checkAvailability(['field' => …, 'value' => …])` for usernames and phone numbers. `signUp`
  rejects a malformed email (`invalid_email`) or phone (`invalid_field`) before sending.
- `getProfile()` and `updateProfile(['name' => …, 'profile' => […]])`: the signed-in user reads
  and changes their own details (only fields the application marks "user can edit").

## 0.4.1 — 2026-12-03

- Require `firebase/php-jwt` `^7.0`. Every 6.x release is flagged by a security advisory
  (PKSA-y2cr-5h3j-g3ys), so Composer refuses to install it and CI could not resolve
  dependencies. The SDK's token verification works unchanged on 7.x.

## 0.4.0 — 2026-12-03

- Google sign-in: `googleSignInUrl(['redirectUri' => …, 'state' => …, 'country' => …])`,
  `exchangeGoogleCode($code)` (the `fox_code` on the redirect URI; returns `signed_in` or
  `mfa_required`) and `completeGoogleSignUp(['ticket' => …, 'country' => …])` for a new user
  whose country is needed. Works the same with Fox Login's Google app and with an application's
  own Google app.
- `getAppConfig()` returns an `AppConfig` with the application's sign-in methods, providers and
  user fields (`fieldMode($key)`); `signUp` takes `profile` with the values of those fields.
  `User::$profile` holds them.
- New error codes `method_disabled`, `missing_field`, `invalid_field` and `field_taken` arrive
  as `FoxLoginError`; `getDetails()['field']` names the field.

## 0.3.1 — 2026-12-02

- `FoxLoginAdmin` accepts per-application secret keys (`sk_live_…`) as well as organization API
  keys (`fk_live_…`). Other keys throw `FoxLoginError` with code `invalid_api_key`. New
  `secretKey` option, same as `apiKey`.

## 0.3.0 — 2026-12-02

- **Breaking:** `signIn()`, `verifySignUp()`, `signInWithCode()` and `confirmPasswordReset()`
  now return `['status' => 'signed_in', 'user' => User]` or
  `['status' => 'mfa_required', 'mfaToken' => string]` instead of a `User` directly.
- Two-factor authentication: on `mfa_required` nothing is stored; call
  `verifyMfa(['mfaToken' => ..., 'code' => ...])` (`POST /v1/client/sign_in/mfa`) to finish the
  sign-in and store the session.

## 0.1.0 — 2026-12-02

- First release: `FoxLogin` client (sign-up with email code, passwordless sign-in and password
  reset, sign-in, rotating sessions, pluggable `SessionStorage`), `TokenVerifier::verifyToken()`
  (EdDSA/Ed25519 only, JWKS cache), `FoxLoginAdmin` management client.
