# FoxLogin for PHP

[![Packagist](https://img.shields.io/packagist/v/metanetsoft/foxlogin)](https://packagist.org/packages/metanetsoft/foxlogin)

Official PHP SDK for [Fox Login](https://foxlogin.app): browser/app client (sign-up, sign-in,
sessions) and server-side token verification + management API.

## Install

```bash
composer require metanetsoft/foxlogin
```

Current release: 1.12.1 (SDK contract 0.11):

```bash
composer require metanetsoft/foxlogin:^1.12
```

Requires PHP >= 8.1 with the `sodium` extension (bundled with PHP by default; verify with
`php -m | grep sodium`).

**AI agents** can start without an account or key: the MCP server at
`https://api.foxlogin.app/mcp` has a `create_account` tool that opens an organization and an
application. A person claims the organization later (`FoxLoginAdmin::createClaimLink()`).

## Two entry points: frontend and server

The namespace says which side code is for:

| Namespace | Runs where | Key | What it has |
|---|---|---|---|
| `FoxLogin\Frontend` | code that acts for a signed-in end user (browser session, app backend-for-frontend, CLI) | publishable `pk_live_…` | `FoxLoginFrontend`: configuration, sign-up (one call or in steps), password and email-code sign-in, password reset, `verifyMfa()` with a code, tokens and refresh, profile, own sessions, sign-out, `locate()` / `checkAvailability()` / `checkIp()`, `getDiscovery()` / `request()` |
| `FoxLogin\Frontend\<Feature>` | same | publishable | one feature each, see below |
| `FoxLogin\Server` | your backend only | secret `sk_live_…` or organization `fk_live_…` | `FoxLoginServer` (Management API), `TokenVerifier::verifyToken()`, `RequestAuth` (request middleware core) |
| `FoxLogin\Laravel`, `FoxLogin\Symfony` | your backend, only if you use that framework | as `FoxLogin\Server` | route middleware / security authenticator, see [Framework integrations](#framework-integrations-laravel-and-symfony) |

Each feature is a class of static functions that take the client as their first argument.
Composer's autoloader loads a class only when it is used, so features the application never
calls are never loaded (an application without passkeys never reads `Passkeys.php`):

| Class | Functions |
|---|---|
| `FoxLogin\Frontend\Social` | `googleSignInUrl`, `oauthSignInUrl` (Google, Microsoft, GitHub, Apple), `handleRedirect` (social returns only), `exchangeGoogleCode`, `completeGoogleSignUp` |
| `FoxLogin\Frontend\MagicLink` | `sendMagicLink`, `handleMagicLinkRedirect`, `signInWithMagicLink`, `signInWithMagicLinkCode` |
| `FoxLogin\Frontend\Passkeys` | `startPasskeyRegistration`, `finishPasskeyRegistration`, `listPasskeys`, `renamePasskey`, `deletePasskey`, `startPasskeySignIn`, `finishPasskeySignIn`, `startPasskeyMfa`, `finishPasskeyMfa` |
| `FoxLogin\Frontend\Mfa` | `setupTotp`, `enableTotp`, `disableTotp`, `sendMfaSmsCode`, `setupSmsMfa`, `enableSmsMfa`, `sendSmsMfaCode`, `removeSmsMfa`, `stepUp` |
| `FoxLogin\Frontend\Sms` | `sendSmsCode`, `signInWithSms` |
| `FoxLogin\Frontend\Hosted` | `createPkce`, `hostedSignInUrl`, `exchangeHostedCode`, `handleHostedRedirect`, `hostedSignOutUrl` |
| `FoxLogin\Frontend\Invitations` | `lookupInvitation`, `acceptInvitation` |

```php
// Frontend (publishable key)
use FoxLogin\Frontend\FoxLoginFrontend;
use FoxLogin\Frontend\Social;

$fox = new FoxLoginFrontend(['publishableKey' => 'pk_live_eu_...']);
$fox->signIn(['identifier' => $identifier, 'password' => $password]);
header('Location: ' . Social::oauthSignInUrl($fox, ['provider' => 'github', 'redirectUri' => 'https://your.app/auth/callback', 'state' => $state]));
// on /auth/callback:
$r = Social::handleRedirect($fox, $_GET, $_SESSION['fox_state'] ?? null);
```

```php
// Server (secret key, your backend only)
use FoxLogin\Server\FoxLoginServer;
use FoxLogin\Server\TokenVerifier;

$claims = TokenVerifier::verifyToken($bearerToken, ['applicationId' => 'app_...']);
$server = new FoxLoginServer(['secretKey' => getenv('FOXLOGIN_SECRET_KEY')]);
$user = $server->getUser('app_...', $claims->sub);
```

`FoxLogin\FoxLogin` stays: it is `FoxLoginFrontend` with every feature as a method
(`$fox->listPasskeys()` instead of `Passkeys::listPasskeys($fox)`), and its `handleRedirect()`
handles social and magic-link returns. The examples below use it; each method has the
same-named function in the class above. `FoxLogin\FoxLoginAdmin` and `FoxLogin\TokenVerifier`
keep working as subclasses of `FoxLogin\Server\FoxLoginServer` and
`FoxLogin\Server\TokenVerifier`.

## Client quick start (end users — publishable key)

```php
use FoxLogin\FoxLogin;

$fox = new FoxLogin(['publishableKey' => 'pk_live_eu_...']);

$fox->signUp(['email' => 'a@b.com', 'password' => 'secret', 'country' => 'DE']);
// -> ['status' => 'verification_sent'], sent by email
$fox->verifySignUp(['email' => 'a@b.com', 'code' => '123456']);

$result = $fox->signIn(['email' => 'a@b.com', 'password' => 'secret']);
if ($result['status'] === 'mfa_required') {
    $user = $fox->verifyMfa(['mfaToken' => $result['mfaToken'], 'code' => readline('Code: ')]);
} else {
    $user = $result['user'];
}
$token = $fox->getToken(); // refreshes automatically when near expiry; send as Bearer <token>

$fox->onChange(function (array $state): void {
    // $state is ['status' => 'signed_in', 'user' => User] or ['status' => 'signed_out']
});

$fox->signOut();
```

`signIn()`, `verifySignUp()`, `signInWithCode()` and `confirmPasswordReset()` all return this
same `['status' => 'signed_in', 'user' => User]` or `['status' => 'mfa_required', 'mfaToken' =>
string]` shape — `mfa_required` means nothing was stored yet, and `verifyMfa()` finishes it. A
third status, `requirements`, is described below.

Passwordless sign-in and password reset are also available:

```php
$fox->sendSignInCode(['email' => 'a@b.com']);
$fox->signInWithCode(['email' => 'a@b.com', 'code' => '123456']);

$fox->startPasswordReset(['email' => 'a@b.com']);
$fox->confirmPasswordReset(['email' => 'a@b.com', 'code' => '654321', 'password' => 'new-secret']);
```

### Session storage

The session (refresh token, access token, user) is kept via a `FoxLogin\SessionStorage`.
`MemoryStorage` (the default) keeps it only for the lifetime of the PHP process — fine for a
single request/response cycle driven purely by a cookie your own backend issues. For a
server-rendered app that should remember the session across requests in the same PHP session, use
`PhpSessionStorage` (start `session_start()` first):

```php
use FoxLogin\FoxLogin;
use FoxLogin\PhpSessionStorage;

session_start();
$fox = new FoxLogin(['publishableKey' => 'pk_live_eu_...', 'storage' => new PhpSessionStorage()]);
```

Implement `FoxLogin\SessionStorage` yourself to store it anywhere else (Redis, an encrypted
cookie, ...).

### Where users are stored

You never pick a region. Each user is stored in the region of the country they choose at
sign-up (Türkiye → TR, every other country → EU), and the SDK sends every call to the right
place: sign-up to the country's region, sign-in and codes to the region that has the address,
every call after sign-in (refresh, sign-out, profile, 2FA, step-up, passkeys, SMS) to the region the account lives in (`accountHost()` names its host). Your code is the same for
every user. `$fox->regionForCountry('TR')` tells you the region of a country; the
`regionHosts` option (e.g. `['EU' => 'http://localhost:8081', 'TR' => 'http://localhost:8082']`)
overrides region hosts for tests or self-hosting.

### Sign in with a username (SDK contract 0.11)

When the application turns on `sign_in.username` (the `username` user field must be on), the
password form takes the email or the username. Pass it as `identifier`; `email` keeps working.

```php
if ($fox->getAppConfig()->usernameSignIn()) {
    // label the field "Email or username"
}
$result = $fox->signIn(['identifier' => 'ece', 'password' => 'secret']);
$fox->locate(['username' => 'ece']); // ['region' => 'TR', 'host' => 'https://tr.auth.foxlogin.app']
```

An identifier without `@` is located as a username (only when `sign_in.username` is on), so the
request goes to the region of that account. A wrong or unknown username answers like a wrong
password: `401 invalid_credentials`.

### Email, phone or username (flexible identifiers)

An application chooses which identifiers its users have: `email`, `phone` (international
format) and `username`, each `required`, `optional` or `off`.
`User::$email` can be `null`; `User::$phone`, `$phoneVerified`, `$username` and `$identifiers`
(a list of `FoxLogin\Identifier`) hold the rest, and `$user->displayIdentifier()` picks one to
show.

```php
$app = $fox->getAppConfig();
$app->identifierMode('phone');   // 'required' | 'optional' | 'off' ("on" is read as "optional")
$app->defaultCallingCode();      // e.g. '90' to prefill the phone input

// Sign up with any identifier the application allows (at least one):
$fox->signUp(['phone' => '+90 532 123 45 67', 'password' => $pw, 'country' => 'TR']);
// -> ['status' => 'verification_sent', 'channel' => 'phone']
$fox->verifySignUp(['phone' => '+905321234567', 'code' => '123456']);

$fox->signUp(['username' => 'ece', 'password' => $pw, 'country' => 'TR']); // signed in at once

// One sign-in box: an email, a phone number or a username.
$fox->signIn(['identifier' => $typed, 'password' => $pw]);
$fox->sendSignInCode(['identifier' => $typed]);                     // /v1/client/sign_in/code
$fox->verifySignInCode(['identifier' => $typed, 'code' => '123456']);
$fox->startPasswordReset(['identifier' => $typed]);
$fox->hostForIdentifier($typed);   // the host of the account's region
```

`signUp()` no longer takes `labels` (it throws `labels_not_allowed` before sending): labels are
set by your backend, see "Let users choose a label" below. A missing identifier throws
`missing_identifier`; a malformed one `invalid_email`, `invalid_phone` or `invalid_username`.
The step-by-step sign-up (`startSignUp`, `checkSignUpCode`, `completeSignUp`) takes `email`,
`phone` or `identifier` the same way.

### Sign-ins that still owe something (`requirements`)

When the application asks for a field or an identifier the user has not given yet (or one that
must be verified), a sign-in answers `['status' => 'requirements', ...]` instead of
`signed_in`. Nothing is stored as a session and `getToken()` stays `null`; the restricted token
is kept apart and only works for the profile and identifier calls:

```php
$r = $fox->signIn(['identifier' => $typed, 'password' => $pw]);
if ($r['status'] === 'requirements') {
    // $r['requirements']: e.g. ['data_required', 'verification_required']
    // $r['details']: ['fields' => [...], 'identifiers' => [...], 'verify' => [...]]
    $fox->updateProfile(['profile' => ['company' => 'Anka']]);       // fill missing fields
    $fox->startIdentifierChange(['action' => 'add', 'kind' => 'email', 'value' => $email]);
    $done = $fox->completeRequirements();  // signed_in, or 403 requirements_pending
}
$fox->pendingRequirements(); // what is still owed (kept in the session storage), or null
```

`verifyMfa()` / `finishMfa()` throw `requirements_pending` when the second step ends in
requirements (`getDetails()` holds `requirements`, `details` and `requirementsToken`); carry on
with `completeRequirements()` as above.

### Users manage their identifiers

Adding or changing an email or phone is a small flow: a strong factor (authenticator, passkey
or recovery code; SMS and email codes never count), then a code to the new value. Removing any
identifier, or adding or changing a username, needs only the factor. No code goes to the old
value. The first email or phone of an account with no verified channel, or a kind the
application requires and the account lacks, needs only the code to the new value. Each call
returns the change with its `steps` (e.g. `factor`, `new_code`).

```php
$list = $fox->listIdentifiers();   // ['identifiers' => [Identifier...], 'factors' => [...], 'frozen' => bool]
$c = $fox->startIdentifierChange(['action' => 'change', 'kind' => 'phone', 'identifierId' => 'idn_...', 'value' => '+905329999999']);
$fox->submitFactor($c['id'], ['totp' => '123456']);       // or recoveryCode, or passkeyToken + credential
$opts = $fox->passkeyOptionsForChange($c['id']);           // for a passkey factor
$fox->resendIdentifierChangeCode($c['id']);
$fox->confirmIdentifierChange($c['id'], ['code' => '222222']); // ['user' => User, 'identifiers' => [...]]
$fox->cancelIdentifierChange($c['id']);
$fox->makeIdentifierPrimary('idn_...');

// From the "this wasn't me" email (no sign-in needed), then restore after signing in again:
$fox->disputeIdentifierChange(['token' => $tokenFromEmail]);
$fox->restoreIdentifierDispute($disputeId, ['totp' => '123456']);
```

Without an authenticator the server answers `403 strong_factor_required`
(`getDetails()['factors']`); a frozen account answers `identifiers_frozen`. The same functions
are in `FoxLogin\Frontend\Identifiers` for `FoxLoginFrontend`. `submitOldCode()` is
deprecated: only changes started before 2026-12-15 carry a legacy `old_code` step.

### Check input before sending

```php
use FoxLogin\Validate;

Validate::isValidEmail('ayse@anka.com.tr');      // true
Validate::normalizePhone('+90 532 123 45 67');   // '+905321234567' (the country code is required)
Validate::isValidPhone('0532 123 45 67');        // false
Validate::isValidUsername('ece_k');              // true
$fox->checkAvailability(['field' => 'username', 'value' => 'ece']); // ['available' => true, …]
```

`checkAvailability` works for usernames and phone numbers (unique in the application across all
regions). Email addresses are never checked this way, so nobody can find out which addresses have
accounts. `signUp()` rejects a malformed email (`invalid_email`) or profile phone
(`invalid_field`) before sending anything.

### Sign in with Google

With a per-visitor `storage` (`PhpSessionStorage`) you may leave `state` and PKCE to the SDK: pass
only `redirectUri`, then call `handleRedirect($_GET)`. A return that cannot be checked throws
`invalid_state`.

```php
// Sign-in page: redirect the browser (the redirect URI must be listed under Redirect URLs).
// state and PKCE are mandatory: keep both in the visitor's session.
$pkce = FoxLogin::createPkce();
$_SESSION['fox_state'] = bin2hex(random_bytes(16));
$_SESSION['fox_verifier'] = $pkce['verifier'];
header('Location: ' . $fox->googleSignInUrl([
    'redirectUri' => 'https://your.app/auth/callback',
    'state' => $_SESSION['fox_state'],
    'codeChallenge' => $pkce['challenge'],
]));

// https://your.app/auth/callback — checks the state, then signs in or asks for more:
$r = $fox->handleRedirect($_GET, $_SESSION['fox_state'] ?? null, $_SESSION['fox_verifier'] ?? null); // null: not a Fox Login return
if ($r === null) {
    // not a Fox Login return
} elseif ($r['status'] === 'country_required') {
    $fox->completeGoogleSignUp(['ticket' => $r['ticket'], 'country' => 'TR']); // ask the user first
} elseif ($r['status'] === 'profile_required') {
    // The application requires fields Google doesn't give ($r['fields'], e.g. ['username']).
    // Ask for them (and the country when $r['country'] is null); fix errors and send again.
    $fox->completeGoogleSignUp([
        'ticket' => $r['ticket'],
        'country' => $r['country'] ?? 'TR',
        'profile' => ['username' => 'ada'],
    ]);
} elseif ($r['status'] === 'mfa_required') {
    $fox->verifyMfa(['mfaToken' => $r['mfaToken'], 'code' => $code]);
}
// fox_error (e.g. "access_denied") throws FoxLoginError with that code.
// exchangeGoogleCode($_GET['fox_code'], $_GET['fox_region'] ?? null) does the code step alone.
```

Whether Google shows Fox Login's app or your own Google app is set in the dashboard; the code is
the same in both cases.

### Sign in with an SMS code

```php
// Dashboard › Login settings › SMS. Users need a phone number in their profile.
$fox->sendSmsCode(['phone' => '+905321234567']); // invalid_field before sending when malformed
$r = $fox->signInWithSms(['phone' => '+905321234567', 'code' => $code]); // like signIn()
```

The code is sent by the region of the user with that number (looked up once and cached).

### Only some countries (IP check)

```php
// Dashboard › Login settings › General: "Only listed countries" + IP check (sign-up, sign-in).
$ip = $fox->checkIp(); // ['country' => 'US', 'signUpAllowed' => false, 'signInAllowed' => true, 'ipCheck' => true]
if (!$ip['signUpAllowed']) {
    echo 'Sign-up is not available in your country.';
}
// The server refuses anyway with FoxLoginError code "ip_country_not_allowed" (403).
```

On a server the IP checked is the one your backend calls Fox Login from.

### Two-factor authentication

```php
// The signed-in user turns 2FA on in their settings:
$otpauthUrl = $fox->setupTotp()['otpauthUrl'];              // show as a QR code
$recoveryCodes = $fox->enableTotp(['code' => $code])['recoveryCodes']; // show the codes once
$fox->disableTotp(['code' => $code]);

// Application policy "required" (dashboard › Login settings › 2FA): a user without 2FA sets it
// up during sign-in, before getting a session.
$r = $fox->signIn(['email' => $email, 'password' => $password]);
if ($r['status'] === 'mfa_setup_required') {
    $otpauthUrl = $fox->setupTotp(['mfaToken' => $r['mfaToken']])['otpauthUrl'];
    $done = $fox->enableTotp(['code' => $code, 'mfaToken' => $r['mfaToken']]); // signed in
    // $done['user'], $done['recoveryCodes']
}
```

`recoveryCodes` is empty when the application turned recovery codes off.

### Sign-up fields

```php
$app = $fox->getAppConfig();   // sign-in methods, providers and user fields of the application
// $app->fieldMode('username') === 'required' -> show a required username input
$fox->signUp([
    'email' => $email, 'password' => $password, 'country' => 'TR',
    'profile' => ['username' => 'ayse', 'plan' => 'pro'],
]);
```

A missing or invalid field throws `FoxLoginError` with code `missing_field` / `invalid_field`
(400) or `field_taken` (409); `$e->getDetails()['field']` names the field. A sign-in method that
is off answers `method_disabled` (403). `User::$profile` holds the field values.

### Users edit their profile

```php
$me = $fox->getProfile();
$fox->updateProfile(['name' => 'Ece', 'profile' => ['company' => 'Anka']]); // only "user can edit" fields
```

Both need a signed-in user (`signed_out`, 401, otherwise) and update the stored user. Errors:
`field_not_editable`, `missing_field`, `invalid_field` (400) and `field_taken` (409). Email,
phone and username are refused with `409 identifier_change_2fa_required`
(`FoxLoginError::IDENTIFIER_CHANGE_2FA_REQUIRED`); `getDetails()`: `field`, `factors` (the
strong factors the account has; empty: set one up first) and `steps` (`['factor', 'new_code']`).
Change them with the identifier calls.

### Sign-up in steps

When the application signs up in steps (`$fox->getAppConfig()->signUp['mode'] === 'steps'`), the
email is confirmed before the password is chosen:

```php
$fox->startSignUp(['email' => $email, 'country' => 'TR']);   // always ['status' => 'verification_sent']
$fox->checkSignUpCode(['email' => $email, 'code' => $code]); // optional: ['status' => 'code_valid']
$r = $fox->completeSignUp([
    'email' => $email, 'code' => $code, 'password' => $password,
    'name' => 'Ayşe', 'profile' => ['username' => 'ayse'],
]); // like signIn()
```

The address goes to the region of `country` (one `wrong_region` answer is followed).

### Password reset by link

When `getAppConfig()->passwordReset['method'] === 'link'`, the email carries a link to your page
with a `prt_…` token instead of a code:

```php
$fox->startPasswordReset(['email' => $email, 'redirectUrl' => 'https://your.app/reset']); // link_sent
// https://your.app/reset?token=prt_…
$fox->checkPasswordResetLink(['token' => $_GET['token']]);                   // ['status' => 'valid']
$r = $fox->confirmPasswordResetLink(['token' => $_GET['token'], 'password' => $new]); // signs in
```

### Confirm it is you (step-up)

Your backend can ask for a recent sign-in before a sensitive action
(`TokenVerifier::requireFreshAuth()`, below). When it answers `step_up_required`:

```php
$fox->stepUp(['password' => $password]); // or ['code' => $totpOrSmsCode] for factor "mfa"
// ['authTime' => …, 'amr' => ['pwd'], 'mfa' => false]; the access token is replaced, the
// refresh token stays. Send the request again.
```

### Invitations

Your backend invites people (`FoxLoginAdmin::createInvitation()`); the email links to your page
with a `fit_…` token:

```php
$invite = $fox->lookupInvitation(['token' => $_GET['token']]);
// $invite['email'], $invite['application']['name'], $invite['password']['required'],
// $invite['userFields'], $invite['inviterName'] …
$r = $fox->acceptInvitation(['token' => $_GET['token'], 'password' => $password, 'name' => 'Ayşe']);
```

### Microsoft, GitHub and Apple

```php
header('Location: ' . $fox->oauthSignInUrl([
    'provider' => 'github',                     // google, microsoft, github or apple
    'redirectUri' => 'https://your.app/auth/callback',
    'state' => $_SESSION['fox_state'],
]));
// The return is handled by handleRedirect() exactly like Google.
```

Any other provider throws `invalid_provider` (status 0) before anything is built. A return with
`fox_error` throws with that code and the message "The sign-in did not finish (…)."; it is not
retryable for `access_denied` and `email_not_verified`.

### Magic links

The email has a link and a six-digit code. The link works once, for 15 minutes, and only in the
browser that asked for it (PKCE, S256). For that a random verifier has to be kept from the request
that asks for the link to the request the link comes back with. PHP makes a new client for every
request, so the default `MemoryStorage` has lost it by then: use one of these two.

**With `PhpSessionStorage`** the SDK keeps the verifier in the visitor's PHP session. Nothing else
to do:

```php
session_start();
$fox = new FoxLogin(['publishableKey' => 'pk_live_eu_...', 'storage' => new PhpSessionStorage()]);

$fox->sendMagicLink(['email' => $email, 'redirectUri' => 'https://your.app/auth/callback']); // link_sent
// On https://your.app/auth/callback?fox_magic=…&fox_region=…, with the same storage:
$r = $fox->handleRedirect($_GET); // like signIn()
```

**With another session** (Laravel, Symfony, your own), or a client that several visitors share,
keep the verifier yourself in the visitor's own server-side session:

```php
use FoxLogin\FoxLogin;
use FoxLogin\Frontend\MagicLink;

$pkce = FoxLogin::createPkce();
session(['magic_verifier' => $pkce['verifier']]);           // Laravel's session, for example
$fox->sendMagicLink(['email' => $email, 'redirectUri' => 'https://your.app/auth/callback',
    'codeChallenge' => $pkce['challenge']]);                // the SDK stores nothing

// On https://your.app/auth/callback, for the same visitor:
$r = MagicLink::handleMagicLinkRedirect($fox, $request->query(), ['codeVerifier' => session('magic_verifier')]);
```

It returns `null` for any other URL, so a page that also takes social returns calls it first and
`$fox->handleRedirect($query, $state)` after it. `signInWithMagicLink()` takes `codeVerifier` too.

**Do not share one client, or one storage, between visitors with the stored verifier.** A storage
holds one verifier: one visitor's verifier would be used for another. This matters for
long-running servers (Octane, Swoole, RoadRunner) and for a storage with a fixed place, such as a
file or a cache key. A command-line or desktop program with one user can keep it in any storage
that lasts.

The SDK keeps the verifier for 15 minutes after the last request (`<session key>:magic`). Asking
again keeps it, so an earlier link still works.

**The email was opened on another device:** the person types the six-digit code from the same
email where they asked for the link.

```php
$r = $fox->signInWithMagicLinkCode(['email' => $email, 'code' => '482913']); // + 'codeVerifier' if you keep it
```

`FoxLoginError` codes (`getErrorCode()`):

- `link_other_browser` (400): the link was opened in another browser than the one that asked for
  it. Nobody is signed in and the link stays usable: ask the person to open it in the browser
  where they asked for it, or to type the code there.
- `magic_link_not_started` (status 0, nothing is sent): the code was entered where no link was
  asked for in the last 15 minutes. Send a new link.
- `invalid_link`, `invalid_code` (400): wrong, already used or expired.

### Two-factor by SMS

```php
// Sign-in that returned mfa_required with 'sms' in $r['factors']:
$fox->sendMfaSmsCode(['mfaToken' => $r['mfaToken']]);
$fox->verifyMfa(['mfaToken' => $r['mfaToken'], 'code' => $code, 'factor' => 'sms']);

// The signed-in user turns it on (or with 'mfaToken' during mfa_setup_required):
$fox->setupSmsMfa(['phone' => '+905321234567']);       // texts a code
$fox->enableSmsMfa(['code' => $code]);                 // ['phone' => '+905321234567', 'user' => null]
$fox->sendSmsMfaCode();                                // a code for removeSmsMfa() or stepUp()
$fox->removeSmsMfa(['code' => $code]);
```

`mfa_required` and `mfa_setup_required` carry `factors` (`totp`, `sms`, `passkey`, `recovery`)
when the server sends them.

### Passkeys

PHP runs on your server, so the browser runs the WebAuthn prompt: pass it `options`
(`navigator.credentials.create({ publicKey: options })` or `.get(...)`) and post
`credential.toJSON()` back. The credential is accepted as an array or a JSON string.

```php
// The signed-in user adds a passkey.
$c = $fox->startPasskeyRegistration();      // ['passkeyToken' => …, 'options' => […], 'expiresIn' => 300]
$pk = $fox->finishPasskeyRegistration(['passkeyToken' => $c['passkeyToken'], 'credential' => $json, 'name' => 'iPhone']);
$fox->listPasskeys();                       // [['id' => …, 'name' => …, 'backedUp' => …, 'createdAt' => …, 'lastUsedAt' => …]]
$fox->renamePasskey(['id' => $pk['id'], 'name' => 'Work phone']);
$fox->deletePasskey(['id' => $pk['id']]);

// Sign in with a passkey, no email typed:
$c = $fox->startPasskeySignIn();
$r = $fox->finishPasskeySignIn(['passkeyToken' => $c['passkeyToken'], 'credential' => $json]);

// A passkey as the second factor ('passkey' in $r['factors']):
$c = $fox->startPasskeyMfa(['mfaToken' => $r['mfaToken']]);
$fox->finishPasskeyMfa(['mfaToken' => $r['mfaToken'], 'passkeyToken' => $c['passkeyToken'], 'credential' => $json]);
```

### Hosted pages

Fox Login can host the sign-in, sign-up and reset pages; your app gets a code back (PKCE S256
and state):

```php
$pkce = FoxLogin::createPkce();
$_SESSION['fox_hosted'] = ['state' => bin2hex(random_bytes(16)), 'codeVerifier' => $pkce['verifier'],
    'redirectUri' => 'https://your.app/auth/hosted'];
header('Location: ' . $fox->hostedSignInUrl([
    'redirectUri' => 'https://your.app/auth/hosted',
    'state' => $_SESSION['fox_hosted']['state'],
    'codeChallenge' => $pkce['challenge'],
    'page' => 'sign-in',                        // sign-in, sign-up or reset-password
    'locale' => 'tr',                           // en, tr or de
]));

// https://your.app/auth/hosted?code=…&state=…&fox_region=…
$r = $fox->handleHostedRedirect($_GET, $_SESSION['fox_hosted']); // invalid_state on a mismatch
// Sign out on the hosted page too:
header('Location: ' . $fox->hostedSignOutUrl(['redirectUri' => 'https://your.app/']));
```

The code is exchanged at the region the page returned (`fox_region`), with
`POST /v1/client/hosted/token`.

## Server quick start (your backend — verify tokens, manage users)

```php
use FoxLogin\TokenVerifier;
use FoxLogin\FoxLoginError;

try {
    $claims = TokenVerifier::verifyToken($bearerToken, ['applicationId' => 'app_123']);
    // $claims->sub is the user id, $claims->rgn the region, $claims->labels custom labels.
} catch (FoxLoginError $e) {
    // $e->getErrorCode(): 'invalid_token' | 'wrong_application' (401) | 'jwks_fetch_failed'
}
```

```php
use FoxLogin\FoxLoginAdmin;

// A secret key (sk_live_...) belongs to one application. Copy it from the application's API keys tab.
$admin = new FoxLoginAdmin(['secretKey' => getenv('FOXLOGIN_SECRET_KEY')]);
$user = $admin->createUser('app_...', ['email' => 'a@b.com', 'country' => 'DE']);
```

A secret key works only inside its own application, within the role you gave it (Full access,
Read and write users, Read only). For work across applications, such as creating a new
application, use an organization API key (`fk_live_...`, page "API keys" in the dashboard).
`apiKey` and `secretKey` are the same option.

```php
$org = new FoxLoginAdmin(['apiKey' => getenv('FOXLOGIN_API_KEY')]);
$app = $org->createApplication(['name' => 'My App', 'region' => 'EU']);
// Since 0.11: 'tokenAlg' => 'ML-DSA-44' signs its tokens with ML-DSA-44 (EdDSA by default).

// Let users sign in with their username (needs the `username` user field on,
// else 400 username_field_off).
$admin->updateApplication('app_...', ['sign_in' => ['username' => true]]);

// An organization an AI agent opened over MCP: the link a person opens to claim it.
$url = $org->createClaimLink(); // 409 already_claimed, 404 not_agent_account
```

Keep both keys on your server. Never ship them to a browser or app.

### Token algorithms (SDK contract 0.10)

Fox Login signs each application's tokens with EdDSA (Ed25519) or ML-DSA-44 (FIPS 204, JWK
`kty: "AKP"`, RFC 9964); the JWKS can hold several keys. The verifier picks the key by `kid`,
requires the token's `alg` to be that key's algorithm, refuses tokens without `kid` and with
`crit` or `b64`, checks `iss`, `exp` (60 s leeway), `nbf` and `sub`, and caches the key set for an
hour (an unknown `kid` refetches it at most every 30 s). A failing JWKS endpoint throws
`jwks_fetch_failed`.

- Pin the application's algorithm (`FoxLoginAdmin::getApplication()->tokenAlg`) so a token signed
  with another algorithm is refused:

  ```php
  $claims = TokenVerifier::verifyToken($token, ['applicationId' => 'app_123', 'algorithm' => 'EdDSA']);
  ```

  Any value other than `EdDSA` or `ML-DSA-44` throws `invalid_option` (status 0).
- **ML-DSA-44 is not available in PHP.** There is no maintained PHP implementation, so this SDK
  does not verify ML-DSA-44 tokens itself: it fails closed with `invalid_token` ("ML-DSA-44 is not
  available in the PHP SDK …"). Keep applications verified with PHP on EdDSA, verify ML-DSA
  tokens with an SDK that supports them (JavaScript, Go, Rust, .NET, Java), or, since 0.11, have
  Fox Login check them from your server:

  ```php
  $r = $admin->verifyToken('app_123', $token); // ['valid' => true, 'alg' => 'ML-DSA-44', 'claims' => SessionClaims]
  ```

  `POST /v1/applications/{appId}/tokens/verify` needs the `users:read` scope and a network call
  per token, so local `TokenVerifier::verifyToken()` stays the default. **Server only:** never
  call it from a browser or an app; a request with `Origin` or `Sec-Fetch-Site` is refused with
  `403 secret_key_in_browser`. Like local verification it does not check whether the session was
  revoked; an invalid token throws `401 invalid_token`.

### Require a recent sign-in

Tokens carry `amr`, `authTime`, `mfa`, `mfaTime`, `email` and `emailVerified`:

```php
$claims = TokenVerifier::verifyToken($token, ['applicationId' => 'app_123']);
TokenVerifier::requireFreshAuth($claims, ['maxAge' => 300]);               // signed in within 5 min
TokenVerifier::requireFreshAuth($claims, ['mfa' => true, 'mfaMaxAge' => 300]); // fresh 2FA
// Otherwise FoxLoginError step_up_required (403), getDetails()['factor'] 'password' or 'mfa':
// return it to the client, which calls $fox->stepUp() and tries again.
```

### Users, invitations and providers

```php
$batch = $admin->batchUsers('app_...', ['usr_eu_1', 'usr_tr_2']);  // data, notFound, regionsUnavailable, partial
$admin->listUserPasskeys('app_...', 'usr_eu_1');
$admin->deleteUserPasskey('app_...', 'usr_eu_1', 'pk_...');

$inv = $admin->createInvitation('app_...', [
    'email' => 'ayse@anka.com.tr', 'country' => 'TR', 'name' => 'Ayşe',
    'labels' => ['role' => 'admin'], 'redirectUrl' => 'https://your.app/join', 'expiresInDays' => 7,
]);
$admin->bulkInvitations('app_...', ['emails' => [...], 'country' => 'TR']); // per-address results
$page = $admin->listInvitations('app_...', ['status' => 'pending', 'limit' => 50]); // nextCursor, counts
$admin->resendInvitation('app_...', $inv->id);
$admin->revokeInvitation('app_...', $inv->id);

$admin->listProviders('app_...');           // google, microsoft, github, apple; secrets never returned
$admin->updateProvider('app_...', 'github', [
    'enabled' => true,
    'mode' => 'custom',                     // 'platform' (Fox Login's app) is Google only
    'credentials' => [
        'clientId' => getenv('GITHUB_CLIENT_ID'),
        'clientSecret' => getenv('GITHUB_CLIENT_SECRET'),
    ],
]);
```

### Identifiers, labels and links

```php
// Any identifier, at least one; the email may be absent.
$admin->createUser('app_...', ['phone' => '+905321234567', 'phoneVerified' => true, 'username' => 'ece', 'country' => 'TR']);
$admin->updateUser('app_...', 'usr_tr_1', ['name' => 'Ece', 'profile' => ['company' => 'Anka']]);
// Emails, phones and usernames are not changed with updateUser (409 identifier_change_required);
// the application owner changes them directly (no codes, no second factor):
$admin->listUserIdentifiers('app_...', 'usr_tr_1');
$r = $admin->addUserIdentifier('app_...', 'usr_tr_1', ['kind' => 'email', 'value' => 'ece@anka.com.tr']);
$admin->updateUserIdentifier('app_...', 'usr_tr_1', 'idn_...', ['primary' => true]);
$admin->deleteUserIdentifier('app_...', 'usr_tr_1', 'idn_...');  // 409 last_identifier / required_identifier
$admin->unfreezeUser('app_...', 'usr_tr_1');
// Each returns ['status' => 'applied', 'identifier', 'identifiers', 'user'], or, when the user
// must approve it first (202), ['status' => 'approval_requested', 'request' => [...]].

$page = $admin->listUsers('app_...', ['emailVerified' => false, 'phoneVerified' => false, 'limit' => 50]);
// data (User[]), nextCursor, hasMore, partial

// A link you sent by email: check it still belongs to that user (410 link_stale otherwise).
$admin->verifyLink($token, ['expectEmail' => 'ece@anka.com.tr', 'expectUserId' => 'usr_tr_1']);
// -> ['valid' => true, 'userId' => 'usr_tr_1', 'identifier' => 'ece@anka.com.tr']
```

#### Recipe: let users choose a label

Users cannot set their own labels at sign-up any more. When they should pick one (a store, a
team, a plan), show the choices in your frontend and let your backend set it with the secret
key, after checking the choice is allowed:

```php
// POST /choose-store on your backend, behind the token middleware
$claims = TokenVerifier::verifyToken($bearer, ['applicationId' => 'app_...']);
$store = $_POST['store'];
if (!in_array($store, ['kadikoy', 'besiktas'], true)) {
    http_response_code(400);
    exit;
}
$labels = $admin->setLabels('app_...', $claims->sub, ['store' => $store]); // replaces all labels
// The next refreshed token carries them: $claims->labels['store'].
```

`setLabels()` replaces the whole map (`[]` clears it) and returns the stored labels.

### Tokens that still owe something

A token issued while a sign-in still owes requirements carries a non-empty `req` claim.
`TokenVerifier::verifyToken()` (and the remote `verifyToken()` of the server client) refuses it
with `403 requirements_pending` (`getDetails()['requirements']`), so your API never treats such
a user as signed in. Tokens now also carry `phoneNumber`, `phoneNumberVerified` and
`preferredUsername`; `email` can be `null`.

### Framework integrations: Laravel and Symfony

`FoxLogin\Laravel` and `FoxLogin\Symfony` are optional parts of this package. The package does
not require Laravel or Symfony (they are only in `suggest`), and Composer loads these classes
only when your application uses them, so a plain PHP or other-framework app never loads them.
Both read the token from `Authorization: Bearer …`, else the `foxlogin_token` cookie, and answer
errors as `{"error": {"code", "message"}}`: `401 signed_out` without a token, `401
invalid_token` / `wrong_application` for a bad one, `403 requirements_pending` for a sign-in that
still owes requirements, `403 forbidden` for a missing label or role.

For any other framework, `FoxLogin\Server\RequestAuth` does the same from header values:
`token($authorization, $cookieHeader)`, `authenticate($token, $options)`, `hasLabel()`,
`requireLabel()`, `requireFreshAuth()` and `errorBody()`.

#### Laravel (10, 11, 12)

The service provider is auto-discovered. Set `FOXLOGIN_APPLICATION_ID` in `.env` (or publish
the config with `php artisan vendor:publish --tag=foxlogin-config`), then use the route
middleware:

```php
use Illuminate\Http\Request;

Route::middleware('foxlogin.auth')->group(function () {
    Route::get('/api/me', fn (Request $request) => ['id' => $request->foxUser()->sub]);

    // Only users whose label "role" is (or contains) admin or editor; else 403 forbidden.
    Route::delete('/api/users/{id}', DeleteUser::class)->middleware('foxlogin.label:role,admin,editor');

    // Only after a sign-in or step-up in the last 5 minutes with a second factor; else 403 step_up_required.
    Route::post('/api/delete-account', DeleteAccount::class)->middleware('foxlogin.fresh:300,mfa');
});

// Signed-in or not: $request->foxUser() is the claims or null.
Route::middleware('foxlogin.optional')->get('/api/feed', Feed::class);
```

`$request->foxUser()` returns the verified `FoxLogin\SessionClaims` (also in
`$request->attributes->get('foxUser')`). The raw `Cookie` header is read first, so a
`foxlogin_token` cookie your frontend set works even in the `web` group, where `EncryptCookies`
would drop it.

#### Symfony (6.4, 7)

Register the bundle and point a stateless firewall at the authenticator:

```php
// config/bundles.php
return [
    // ...
    FoxLogin\Symfony\FoxLoginBundle::class => ['all' => true],
];
```

```yaml
# config/packages/foxlogin.yaml
foxlogin:
  application_id: '%env(FOXLOGIN_APPLICATION_ID)%'
  # role_label: role      # label whose values become roles: role=admin -> ROLE_ADMIN
  # cookie: foxlogin_token # false: Authorization header only

# config/packages/security.yaml
security:
  firewalls:
    api:
      pattern: ^/api
      stateless: true
      custom_authenticators: [FoxLogin\Symfony\FoxLoginAuthenticator]
      entry_point: FoxLogin\Symfony\FoxLoginAuthenticator
      access_denied_handler: FoxLogin\Symfony\JsonAccessDeniedHandler
  access_control:
    - { path: ^/api/admin, roles: ROLE_ADMIN }
    - { path: ^/api, roles: ROLE_USER }
```

The signed-in user is a `FoxLogin\Symfony\FoxLoginUser` (`getClaims()`, `getUserIdentifier()`
= the user id) with `ROLE_USER` plus `ROLE_<VALUE>` for each value of the role label, so
`#[IsGranted('ROLE_ADMIN')]` works too; the claims are also the request attribute `foxUser`.
For a recent sign-in check, call `TokenVerifier::requireFreshAuth($user->getClaims(), [...])`.

## Hosts and paths: the discovery document

The SDK does not hard-code where Fox Login's servers are. On first use it reads the
deployment's discovery document, `GET /.well-known/foxlogin-configuration` (which regions
exist, their hosts, the key sets, and the method, path and kind of server of every
operation), and sends every call where the document says. A region or path added after this
version was released is used without updating the package.

- **Cache.** The document is kept in memory (and, in `FoxLogin`, in the session storage) for
  its `max-age` (5 minutes). After that the next call revalidates it with `If-None-Match`
  before it is used (PHP has no background work); a `304` keeps the copy. `FoxLoginAdmin` and
  `TokenVerifier` share one copy per process.
- **Fallback.** When Fox Login cannot be reached, or answers something that is not a usable
  document, calls go on with the last good copy, and without one with the built-in hosts and
  paths (today's). A failed read is retried after a minute, not on every call. Discovery
  never fails a sign-in by itself.
- **Host check.** A document is used only when every host in it is `https` on `foxlogin.app`
  or a name under it. Anything else (a tampered or misconfigured document) is ignored and the
  last good copy stays in use.
- **`FOXLOGIN_BASE_URL` (staging, self-hosting).** Set this environment variable to the
  deployment root, e.g. `FOXLOGIN_BASE_URL=https://api-staging.foxlogin.app`, and every client
  (`FoxLogin`, `FoxLoginAdmin`, `TokenVerifier::verifyToken`) reads the discovery document there
  and uses its region hosts, management API and key sets, with no code change. It is read with
  `getenv()` (else `$_ENV`); surrounding spaces and trailing slashes are dropped and an empty
  value counts as unset. An explicit `baseUrl` or `discoveryUrl` option wins over the variable.
- **Override (tests, self-hosting, staging).** `baseUrl` reads the document from that host and
  trusts that host name; `discoveryUrl` reads it from another address;
  `'allowedHosts' => ['auth.example.com', 'http://localhost:8081']` lets the document name
  other hosts. `http` is accepted only for `localhost`, `127.0.0.1` and `::1`, and only when
  allowed this way. `regionHosts` still pins a region's host.

```php
$fox = new FoxLogin(['publishableKey' => 'pk_live_eu_...', 'baseUrl' => 'http://localhost:8081']);
$doc = $fox->getDiscovery(); // the document in use (or the built-ins)

// Any operation by its name (operationId in the API reference), also one newer than the package:
$sessions = $fox->request('client.sessions.list'); // signed-in user's region
$start = $fox->operationUrl('oauth.start', ['params' => ['provider' => 'github']]);

$admin = new FoxLoginAdmin(['secretKey' => getenv('FOXLOGIN_SECRET_KEY')]);
$admin->request('users.sessions.revoke_all', ['params' => ['app_id' => 'app_...', 'user_id' => 'usr_...']]);
```

`request()` fills the `{name}` placeholders of the path from `params` (URL-encoded), adds
`query`, sends `body` as JSON and throws `FoxLoginError` like the typed methods
(`unknown_operation`, `missing_parameter`, and `wrong_server` for an operation of the other
class). `TokenVerifier::verifyToken` uses the document too: the key sets of every region
(`jwks_uris`) and its `issuer`; `jwksUrl`, `keys` and `issuer` still override them, and
`discoveryUrl` / `allowedHosts` work as above.

## Errors

Every failed call throws `FoxLogin\FoxLoginError` with `getStatus()`, `getErrorCode()`,
`getMessage()`, `isRetryable()`, `getRetryAfter()` (seconds, from `Retry-After`), `getRegion()`
and `getDetails()` (e.g. `['user_id' => '...']` on `email_exists`).

Compare codes with `$e->is(FoxLoginError::LINK_STALE)`. Constants for the identifier codes:
`STRONG_FACTOR_REQUIRED`, `LINK_STALE`, `REQUIREMENTS_PENDING`, `IDENTIFIER_TAKEN`,
`IDENTIFIER_CHANGE_REQUIRED`, `IDENTIFIER_CHANGE_2FA_REQUIRED`, `LAST_IDENTIFIER`, `REQUIRED_IDENTIFIER`,
`IDENTIFIERS_FROZEN`, `LABELS_NOT_ALLOWED`, `MISSING_IDENTIFIER`, `PLAN_LIMIT`,
`CUSTOM_FIELD_NOT_DELETABLE`, `INVALID_EMAIL`, `INVALID_PHONE`, `INVALID_USERNAME`.

## Testing your own code against this SDK

Inject a Guzzle client built on `GuzzleHttp\Handler\MockHandler` via the `httpClient` option on
both `FoxLogin` and `FoxLoginAdmin` — see `tests/MockHttp.php` in this repository for the helper
used by the SDK's own test suite.

## Development

```bash
composer install
vendor/bin/phpunit
```

## License

MIT — see [LICENSE](LICENSE).
