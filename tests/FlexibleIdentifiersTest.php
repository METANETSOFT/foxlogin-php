<?php

declare(strict_types=1);

namespace FoxLogin\Tests;

use Firebase\JWT\JWT;
use FoxLogin\AppConfig;
use FoxLogin\FoxLogin;
use FoxLogin\FoxLoginError;
use FoxLogin\Frontend\Identifiers;
use FoxLogin\Identifier;
use FoxLogin\MemoryStorage;
use FoxLogin\Server\FoxLoginServer;
use FoxLogin\SessionClaims;
use FoxLogin\TokenVerifier;
use FoxLogin\User;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\RequestInterface;

/**
 * Flexible sign-in identifiers: users with an email, a phone or a username (email may be
 * absent), the `requirements` sign-in status and its restricted token, identifier management,
 * guests, the new error codes and the server calls (identifiers, labels, link checks).
 */
final class FlexibleIdentifiersTest extends TestCase
{
    /** @return array<string, mixed> */
    private static function phoneUser(): array
    {
        return array_merge(Fixtures::user(), [
            'email' => null,
            'email_verified' => false,
            'phone' => '+905321234567',
            'phone_verified' => true,
            'username' => 'ece',
            'identifiers' => [
                ['id' => 'idn_1', 'kind' => 'phone', 'value' => '+905321234567', 'verified' => true, 'verified_at' => '2026-12-13T10:00:00Z', 'primary' => true, 'state' => 'active', 'source' => 'user', 'created_at' => '2026-12-13T10:00:00Z'],
                ['id' => 'idn_2', 'kind' => 'username', 'value' => 'ece', 'verified' => true, 'verified_at' => '2026-12-13T10:00:00Z', 'primary' => true, 'state' => 'active', 'source' => 'guest', 'created_at' => '2026-12-13T10:00:00Z'],
                ['id' => 'idn_3', 'kind' => 'email', 'value' => 'old@example.com', 'verified' => false, 'verified_at' => null, 'primary' => false, 'state' => 'quarantined', 'source' => 'owner', 'created_at' => '2026-12-13T10:00:00Z'],
            ],
            'frozen' => false,
            'identifier_change' => ['id' => 'chg_1', 'kind' => 'email', 'action' => 'add'],
        ]);
    }

    /** @return array<string, mixed> The answer of a sign-in that still owes something. */
    private static function requirementsAnswer(): array
    {
        return array_merge(['user' => self::phoneUser()], Fixtures::pair(1), [
            'access_token' => 'rq1',
            'status' => 'requirements',
            'requirements' => ['data_required', 'verification_required'],
            'details' => ['fields' => ['company'], 'identifiers' => ['email'], 'verify' => [['id' => 'idn_1', 'kind' => 'phone', 'value' => '+905321234567']]],
            'requirements_token' => 'rq1',
        ]);
    }

    private static function fake(array $routes): FakeFox
    {
        $f = new FakeFox(null, $routes + ['POST /v1/client/locate' => [404, []]]);
        $f->docStatus = 404;
        return $f;
    }

    /** @return array<string, mixed> */
    private static function body(RequestInterface $r): array
    {
        $decoded = json_decode((string) $r->getBody(), true);
        return is_array($decoded) ? $decoded : [];
    }

    private static function code(callable $fn): string
    {
        try {
            $fn();
        } catch (FoxLoginError $e) {
            return $e->getErrorCode();
        }
        self::fail('Expected a FoxLoginError.');
    }

    // ---- Models ----

    public function testAUserWithoutAnEmailDecodesWithPhoneUsernameAndIdentifiers(): void
    {
        $user = User::fromArray(self::phoneUser());
        self::assertNull($user->email);
        self::assertFalse($user->emailVerified);
        self::assertSame('+905321234567', $user->phone);
        self::assertTrue($user->phoneVerified);
        self::assertSame('ece', $user->username);
        self::assertFalse($user->frozen);
        self::assertSame(['id' => 'chg_1', 'kind' => 'email', 'action' => 'add'], $user->identifierChange);
        self::assertSame('+905321234567', $user->displayIdentifier());
        self::assertCount(3, $user->identifiers ?? []);
        [$phone, $username, $email] = $user->identifiers ?? [];
        self::assertSame(Identifier::PHONE, $phone->kind);
        self::assertTrue($phone->primary);
        self::assertSame('2026-12-13T10:00:00Z', $phone->verifiedAt);
        self::assertSame('guest', $username->source);
        self::assertSame('quarantined', $email->state);
        self::assertFalse($email->verified);
        self::assertNull($email->verifiedAt);

        // Stored and read back (session storage) unchanged.
        self::assertEquals($user, User::fromArray(json_decode(json_encode($user->toArray(), JSON_THROW_ON_ERROR), true)));
    }

    public function testAnOlderUserStillDecodes(): void
    {
        $user = User::fromArray(Fixtures::user());
        self::assertSame('a@b.com', $user->email);
        self::assertNull($user->phone);
        self::assertFalse($user->phoneVerified);
        self::assertNull($user->identifiers);
        self::assertNull($user->frozen);
        self::assertArrayNotHasKey('identifiers', $user->toArray());
    }

    public function testTokenClaimsCarryTheIdentifierClaimsAndReq(): void
    {
        $claims = SessionClaims::fromArray([
            'iss' => 'https://api.foxlogin.app', 'sub' => 'usr_eu_1', 'rgn' => 'EU', 'app' => 'app_1', 'sid' => 'ses_1',
            'labels' => [], 'iat' => 1, 'exp' => 2,
            'phone_number' => '+905321234567', 'phone_number_verified' => true, 'preferred_username' => 'ece',
            'req' => ['data_required', 7],
        ]);
        self::assertNull($claims->email);
        self::assertNull($claims->emailVerified);
        self::assertSame('+905321234567', $claims->phoneNumber);
        self::assertTrue($claims->phoneNumberVerified);
        self::assertSame('ece', $claims->preferredUsername);
        self::assertSame(['data_required'], $claims->req);
        self::assertTrue($claims->hasRequirements());

        $full = SessionClaims::fromArray(['sub' => 'usr_eu_1', 'email' => 'a@b.com', 'email_verified' => true]);
        self::assertSame([], $full->req);
        self::assertFalse($full->hasRequirements());
        self::assertNull($full->phoneNumber);
    }

    public function testAppInfoHasIdentifiersAndFieldModes(): void
    {
        $config = AppConfig::fromArray([
            'sign_in' => ['password' => true, 'email_code' => false, 'username' => true],
            'user_fields' => [
                'fields' => ['email' => ['mode' => 'optional', 'editable' => true], 'nickname' => ['mode' => 'on', 'editable' => true]],
                'custom' => [
                    ['key' => 'team', 'label' => 'Team', 'type' => 'text', 'mode' => 'off', 'editable' => true, 'off_since' => '2026-12-01T00:00:00Z'],
                    ['key' => 'dept', 'label' => 'Dept', 'type' => 'text', 'mode' => 'required', 'editable' => true, 'off_since' => null],
                ],
            ],
            'identifiers' => ['email' => 'optional', 'phone' => 'required', 'username' => 'on', 'guest' => true, 'default_calling_code' => '90'],
            'label_groups' => [['key' => 'ignored']],
        ]);
        self::assertSame(['email' => 'optional', 'phone' => 'required', 'username' => 'optional', 'guest' => true, 'default_calling_code' => '90'], $config->identifiers);
        self::assertSame('required', $config->identifierMode('phone'));
        self::assertTrue($config->guestEnabled());
        self::assertSame('90', $config->defaultCallingCode());
        self::assertSame('optional', $config->fieldMode('email'));
        self::assertSame('optional', $config->fieldMode('nickname'), '"on" is an alias of "optional"');
        self::assertSame('2026-12-01T00:00:00Z', $config->customFieldOffSince('team'));
        self::assertNull($config->customFieldOffSince('dept'));
        self::assertFalse(property_exists($config, 'labelGroups'));

        $old = AppConfig::fromArray(['sign_in' => ['password' => true, 'email_code' => false]]);
        self::assertNull($old->identifiers);
        self::assertSame('required', $old->identifierMode('email'));
        self::assertSame('off', $old->identifierMode('phone'));
        self::assertFalse($old->guestEnabled());
        self::assertNull($old->defaultCallingCode());
    }

    // ---- Errors ----

    public function testNewErrorCodesHaveConstantsAndIs(): void
    {
        $e = new FoxLoginError(410, 'link_stale', 'This link is no longer valid.');
        self::assertTrue($e->is(FoxLoginError::LINK_STALE));
        self::assertFalse($e->is(FoxLoginError::REQUIREMENTS_PENDING));
        foreach ([
            'STRONG_FACTOR_REQUIRED' => 'strong_factor_required', 'LINK_STALE' => 'link_stale',
            'REQUIREMENTS_PENDING' => 'requirements_pending', 'IDENTIFIER_TAKEN' => 'identifier_taken',
            'IDENTIFIER_CHANGE_REQUIRED' => 'identifier_change_required', 'LAST_IDENTIFIER' => 'last_identifier',
            'IDENTIFIER_CHANGE_2FA_REQUIRED' => 'identifier_change_2fa_required',
            'REQUIRED_IDENTIFIER' => 'required_identifier', 'IDENTIFIERS_FROZEN' => 'identifiers_frozen',
            'LABELS_NOT_ALLOWED' => 'labels_not_allowed', 'GUEST_DISABLED' => 'guest_disabled',
            'MISSING_IDENTIFIER' => 'missing_identifier', 'INVALID_EMAIL' => 'invalid_email',
            'INVALID_PHONE' => 'invalid_phone', 'INVALID_USERNAME' => 'invalid_username',
        ] as $name => $code) {
            self::assertSame($code, constant(FoxLoginError::class . '::' . $name));
        }
    }

    public function testServerErrorCodesPassThroughWithTheirDetails(): void
    {
        $f = self::fake(['POST /v1/client/sign_in' => [409, ['error' => ['code' => 'identifier_taken', 'message' => 'Taken.', 'details' => ['kind' => 'phone']]]]]);
        $fox = new FoxLogin(['publishableKey' => 'pk_live_eu_x', 'httpClient' => $f->client]);
        try {
            $fox->signIn(['email' => 'a@b.com', 'password' => 'pw']);
            self::fail('Expected identifier_taken.');
        } catch (FoxLoginError $e) {
            self::assertTrue($e->is(FoxLoginError::IDENTIFIER_TAKEN));
            self::assertSame(409, $e->getStatus());
            self::assertSame(['kind' => 'phone'], $e->getDetails());
        }
    }

    // ---- Sign-up ----

    public function testSignUpWithAPhoneOnlySendsACodeByPhone(): void
    {
        $f = self::fake([
            'POST eu.auth.foxlogin.app/v1/client/sign_up' => static fn (RequestInterface $r): array => [202, ['status' => 'verification_sent', 'channel' => 'phone', 'echo' => self::body($r)]],
            'POST eu.auth.foxlogin.app/v1/client/sign_up/verify' => static fn (RequestInterface $r): array => [200, array_merge(['user' => self::phoneUser(), 'echo' => self::body($r)], Fixtures::pair(1))],
        ]);
        $fox = new FoxLogin(['publishableKey' => 'pk_live_eu_x', 'httpClient' => $f->client]);

        $sent = $fox->signUp(['phone' => '+90 532 123 45 67', 'password' => 'pw-long-enough', 'country' => 'DE']);
        self::assertSame(['status' => 'verification_sent', 'channel' => 'phone'], $sent);
        $body = self::body($f->calls[count($f->calls) - 1]);
        self::assertSame(['phone' => '+905321234567', 'password' => 'pw-long-enough', 'country' => 'DE'], $body);

        $done = $fox->verifySignUp(['phone' => '+905321234567', 'code' => '123456']);
        self::assertSame('signed_in', $done['status']);
        self::assertNull($done['user']->email);
        self::assertSame(['phone' => '+905321234567', 'code' => '123456'], self::body($f->calls[count($f->calls) - 1]));
    }

    public function testSignUpWithAUsernameOnlySignsInAtOnce(): void
    {
        $f = self::fake(['POST /v1/client/sign_up' => [200, array_merge(['user' => self::phoneUser()], Fixtures::pair(1))]]);
        $fox = new FoxLogin(['publishableKey' => 'pk_live_eu_x', 'httpClient' => $f->client]);
        $r = $fox->signUp(['username' => 'ece', 'password' => 'pw-long-enough', 'country' => 'DE']);
        self::assertSame('signed_in', $r['status']);
        self::assertSame('at1', $fox->getToken());
    }

    public function testSignUpChecksIdentifiersAndRefusesLabelsBeforeSending(): void
    {
        $f = self::fake([]);
        $fox = new FoxLogin(['publishableKey' => 'pk_live_eu_x', 'httpClient' => $f->client]);
        self::assertSame(FoxLoginError::MISSING_IDENTIFIER, self::code(fn () => $fox->signUp(['password' => 'x', 'country' => 'DE'])));
        self::assertSame(FoxLoginError::LABELS_NOT_ALLOWED, self::code(fn () => $fox->signUp(['email' => 'a@b.com', 'password' => 'x', 'country' => 'DE', 'labels' => ['store' => 'x']])));
        self::assertSame(FoxLoginError::INVALID_PHONE, self::code(fn () => $fox->signUp(['phone' => '0532', 'password' => 'x', 'country' => 'DE'])));
        self::assertSame(FoxLoginError::INVALID_USERNAME, self::code(fn () => $fox->signUp(['username' => 'a@b', 'password' => 'x', 'country' => 'DE'])));
        self::assertSame(FoxLoginError::INVALID_EMAIL, self::code(fn () => $fox->signUp(['email' => 'nope', 'password' => 'x', 'country' => 'DE'])));
        self::assertSame([], $f->api());
    }

    public function testGuestSignUp(): void
    {
        $f = self::fake([
            'POST tr.auth.foxlogin.app/v1/client/sign_up/guest' => static fn (RequestInterface $r): array => [200, array_merge(['user' => array_merge(self::phoneUser(), ['region' => 'TR', 'id' => 'usr_tr_1', 'username' => 'guest-ab12c']), 'echo' => self::body($r)], Fixtures::pair(1))],
        ]);
        $fox = new FoxLogin(['publishableKey' => 'pk_live_eu_x', 'httpClient' => $f->client]);
        $r = $fox->signUpAsGuest(['country' => 'TR']);
        self::assertSame('signed_in', $r['status']);
        self::assertSame('guest-ab12c', $r['user']->username);
        $guest = array_values(array_filter($f->calls, static fn (RequestInterface $r): bool => $r->getUri()->getPath() === '/v1/client/sign_up/guest'));
        self::assertSame(['country' => 'TR'], self::body($guest[0]));

        $off = self::fake(['POST /v1/client/sign_up/guest' => [403, ['error' => ['code' => 'guest_disabled', 'message' => 'No guests.']]]]);
        $fox = new FoxLogin(['publishableKey' => 'pk_live_eu_x', 'httpClient' => $off->client]);
        self::assertSame(FoxLoginError::GUEST_DISABLED, self::code(fn () => $fox->signUpAsGuest(['country' => 'DE'])));
    }

    // ---- Sign-in with an identifier ----

    public function testSignInCodesAndPasswordResetTakeAnIdentifier(): void
    {
        $f = self::fake([
            'POST /v1/client/sign_in/code' => static fn (RequestInterface $r): array => [202, ['status' => 'code_sent', 'echo' => self::body($r)]],
            'POST /v1/client/sign_in/code/verify' => [200, array_merge(['user' => self::phoneUser()], Fixtures::pair(1))],
            'POST /v1/client/password_reset' => [202, ['status' => 'code_sent']],
            'POST /v1/client/password_reset/confirm' => [200, array_merge(['user' => self::phoneUser()], Fixtures::pair(2))],
        ]);
        $fox = new FoxLogin(['publishableKey' => 'pk_live_eu_x', 'httpClient' => $f->client]);

        self::assertSame(['status' => 'code_sent'], $fox->sendSignInCode(['identifier' => ' 05321234567 ']));
        self::assertSame(['identifier' => '05321234567'], self::body($f->calls[count($f->calls) - 1]));
        self::assertSame('signed_in', $fox->verifySignInCode(['identifier' => '05321234567', 'code' => '111111'])['status']);
        self::assertSame(['identifier' => '05321234567', 'code' => '111111'], self::body($f->calls[count($f->calls) - 1]));

        self::assertSame(['status' => 'code_sent'], $fox->startPasswordReset(['identifier' => '+905321234567']));
        self::assertSame(['identifier' => '+905321234567'], self::body($f->calls[count($f->calls) - 1]));
        $fox->confirmPasswordReset(['identifier' => '+905321234567', 'code' => '222222', 'password' => 'new-password']);
        self::assertSame(['identifier' => '+905321234567', 'code' => '222222', 'password' => 'new-password'], self::body($f->calls[count($f->calls) - 1]));
        self::assertSame('at2', $fox->getToken());

        $paths = $f->api();
        self::assertContains('eu.auth.foxlogin.app/v1/client/sign_in/code/verify', $paths);
        self::assertNotContains('eu.auth.foxlogin.app/v1/client/sign_in/email_code', $paths);
    }

    public function testAnIdentifierIsLocatedAsSuchWhenTheServerKnowsIdentifiers(): void
    {
        $f = self::fake([
            'GET /v1/client/app' => [200, ['identifiers' => ['email' => 'optional', 'phone' => 'optional', 'username' => 'optional', 'guest' => false, 'default_calling_code' => '90']]],
            'POST eu.auth.foxlogin.app/v1/client/locate' => static fn (RequestInterface $r): array => [200, ['region' => 'TR', 'host' => 'https://tr.auth.foxlogin.app', 'echo' => self::body($r)]],
            'POST tr.auth.foxlogin.app/v1/client/sign_in' => [200, array_merge(['user' => array_merge(self::phoneUser(), ['region' => 'TR'])], Fixtures::pair(1))],
        ]);
        $fox = new FoxLogin(['publishableKey' => 'pk_live_eu_x', 'httpClient' => $f->client]);
        $fox->signIn(['identifier' => '0532 123 45 67', 'password' => 'pw']);
        $locate = array_values(array_filter($f->calls, static fn (RequestInterface $r): bool => $r->getUri()->getPath() === '/v1/client/locate'));
        self::assertSame(['identifier' => '0532 123 45 67'], self::body($locate[0]));
        self::assertSame('https://tr.auth.foxlogin.app', $fox->hostForIdentifier('0532 123 45 67'));
        self::assertSame('tr.auth.foxlogin.app/v1/client/sign_in', $f->api()[count($f->api()) - 1]);
    }

    // ---- Requirements ----

    public function testARequirementsOutcomeIsNotASignedInSession(): void
    {
        $storage = new MemoryStorage();
        $f = self::fake([
            'POST /v1/client/sign_in' => [200, self::requirementsAnswer()],
            'PATCH /v1/client/profile' => static fn (RequestInterface $r): array => [200, array_merge(self::phoneUser(), ['profile' => ['company' => 'Anka'], 'auth' => $r->getHeaderLine('Authorization')])],
            'POST /v1/client/requirements/complete' => static fn (RequestInterface $r): array => $r->getHeaderLine('Authorization') === 'Bearer rq1'
                ? [200, array_merge(['user' => self::phoneUser()], Fixtures::pair(5))]
                : [401, ['error' => ['code' => 'invalid_token', 'message' => 'no']]],
        ]);
        $fox = new FoxLogin(['publishableKey' => 'pk_live_eu_x', 'httpClient' => $f->client, 'storage' => $storage]);

        $r = $fox->signIn(['identifier' => '+905321234567', 'password' => 'pw']);
        self::assertSame('requirements', $r['status']);
        self::assertSame(['data_required', 'verification_required'], $r['requirements']);
        self::assertSame(['company'], $r['details']['fields']);
        self::assertSame(['email'], $r['details']['identifiers']);
        self::assertSame('idn_1', $r['details']['verify'][0]['id']);
        self::assertSame('rq1', $r['requirementsToken']);
        self::assertSame(600, $r['expiresIn']);
        self::assertSame('usr_eu_1', $r['user']?->id);

        // Not signed in: no token for your backend, state signed out.
        self::assertNull($fox->getToken());
        self::assertSame('signed_out', $fox->state()['status']);
        self::assertSame('rq1', $fox->requirementsToken());

        // A new instance (next PHP request) still has it.
        $next = new FoxLogin(['publishableKey' => 'pk_live_eu_x', 'httpClient' => $f->client, 'storage' => $storage]);
        self::assertSame('rq1', $next->pendingRequirements()['requirementsToken'] ?? null);

        // The profile call fills in what is owed with the restricted token.
        $user = $next->updateProfile(['profile' => ['company' => 'Anka']]);
        self::assertSame(['company' => 'Anka'], $user->profile);
        $patch = array_values(array_filter($f->calls, static fn (RequestInterface $r): bool => $r->getMethod() === 'PATCH'));
        self::assertSame('Bearer rq1', $patch[0]->getHeaderLine('Authorization'));

        $done = $next->completeRequirements();
        self::assertSame('signed_in', $done['status']);
        self::assertSame('at5', $next->getToken());
        self::assertNull($next->pendingRequirements());
        self::assertNull($storage->get('foxlogin:pk_live_eu_x:requirements'));
    }

    public function testCompleteRequirementsWithoutAWaitingSignInIsSignedOut(): void
    {
        $fox = new FoxLogin(['publishableKey' => 'pk_live_eu_x', 'httpClient' => self::fake([])->client]);
        self::assertSame('signed_out', self::code(fn () => $fox->completeRequirements()));
        self::assertSame('signed_out', self::code(fn () => $fox->getProfile()));
    }

    public function testCompleteRequirementsStillOwedIsRequirementsPending(): void
    {
        $f = self::fake([
            'POST /v1/client/sign_in' => [200, self::requirementsAnswer()],
            'POST /v1/client/requirements/complete' => [403, ['error' => ['code' => 'requirements_pending', 'message' => 'Still owed.', 'details' => ['requirements' => ['data_required']]]]],
        ]);
        $fox = new FoxLogin(['publishableKey' => 'pk_live_eu_x', 'httpClient' => $f->client]);
        $fox->signIn(['email' => 'a@b.com', 'password' => 'pw']);
        try {
            $fox->completeRequirements();
            self::fail('Expected requirements_pending.');
        } catch (FoxLoginError $e) {
            self::assertTrue($e->is(FoxLoginError::REQUIREMENTS_PENDING));
            self::assertSame(403, $e->getStatus());
            self::assertSame(['data_required'], $e->getDetails()['requirements']);
        }
        self::assertSame('rq1', $fox->requirementsToken());
    }

    public function testAnMfaStepThatEndsInRequirementsThrowsRequirementsPending(): void
    {
        $f = self::fake([
            'POST /v1/client/sign_in' => [200, ['status' => 'mfa_required', 'mfa_token' => 'mfa_1', 'factors' => ['totp']]],
            'POST /v1/client/sign_in/mfa' => [200, self::requirementsAnswer()],
        ]);
        $fox = new FoxLogin(['publishableKey' => 'pk_live_eu_x', 'httpClient' => $f->client]);
        self::assertSame('mfa_required', $fox->signIn(['email' => 'a@b.com', 'password' => 'pw'])['status']);
        try {
            $fox->verifyMfa(['mfaToken' => 'mfa_1', 'code' => '123456']);
            self::fail('Expected requirements_pending.');
        } catch (FoxLoginError $e) {
            self::assertSame(FoxLoginError::REQUIREMENTS_PENDING, $e->getErrorCode());
            self::assertSame('rq1', $e->getDetails()['requirementsToken']);
        }
        self::assertNull($fox->getToken());
        self::assertSame(['data_required', 'verification_required'], $fox->pendingRequirements()['requirements'] ?? null);
    }

    // ---- Identifier management ----

    public function testIdentifierChangeFlow(): void
    {
        $change = ['change' => ['id' => 'chg_1', 'action' => 'change', 'kind' => 'phone', 'steps' => [['step' => 'factor', 'done' => false], ['step' => 'new_code', 'done' => false]], 'factors' => ['totp', 'passkey'], 'expires_at' => '2026-12-13T11:00:00Z']];
        $seen = [];
        $record = static function (array $answer, int $status = 200) use (&$seen): \Closure {
            return static function (RequestInterface $r) use ($answer, $status, &$seen): array {
                $seen[] = [$r->getMethod() . ' ' . $r->getUri()->getPath(), self::body($r), $r->getHeaderLine('Authorization')];
                return [$status, $answer];
            };
        };
        $f = self::fake([
            'POST /v1/client/sign_in' => [200, array_merge(['user' => self::phoneUser()], Fixtures::pair(1))],
            'GET /v1/client/identifiers' => $record(['identifiers' => self::phoneUser()['identifiers'], 'factors' => ['totp' => true, 'passkey' => false, 'recovery_codes' => true], 'frozen' => false]),
            'POST /v1/client/identifiers/changes' => $record($change, 201),
            // Legacy: only changes started before 2026-12-15 carry an old_code step.
            'POST /v1/client/identifiers/changes/chg_1/old_code' => $record($change),
            'POST /v1/client/identifiers/changes/chg_1/passkey/options' => $record(['passkey_token' => 'pkt_1', 'options' => ['publicKey' => ['challenge' => 'x']]]),
            'POST /v1/client/identifiers/changes/chg_1/factor' => $record($change),
            'POST /v1/client/identifiers/changes/chg_1/resend' => $record(['status' => 'code_sent'], 202),
            'POST /v1/client/identifiers/changes/chg_1/confirm' => $record(['user' => array_merge(self::phoneUser(), ['phone' => '+905329999999']), 'identifiers' => self::phoneUser()['identifiers']]),
            'DELETE /v1/client/identifiers/changes/chg_1' => $record([], 204),
            'POST /v1/client/identifiers/idn_3/primary' => $record(['identifiers' => self::phoneUser()['identifiers']]),
            'POST /v1/client/identifiers/dispute' => $record(['status' => 'frozen', 'dispute_id' => 'dsp_1']),
            'POST /v1/client/identifiers/disputes/dsp_1/restore' => $record(['user' => self::phoneUser()]),
        ]);
        $fox = new FoxLogin(['publishableKey' => 'pk_live_eu_x', 'httpClient' => $f->client]);
        $fox->signIn(['email' => 'a@b.com', 'password' => 'pw']);

        $list = $fox->listIdentifiers();
        self::assertCount(3, $list['identifiers']);
        self::assertSame(['totp' => true, 'passkey' => false, 'recovery_codes' => true], $list['factors']);
        self::assertFalse($list['frozen']);

        $c = $fox->startIdentifierChange(['action' => 'change', 'kind' => 'phone', 'identifierId' => 'idn_1', 'value' => '+90 532 999 99 99']);
        self::assertSame('chg_1', $c['id']);
        self::assertSame([['step' => 'factor', 'done' => false], ['step' => 'new_code', 'done' => false]], $c['steps']);
        self::assertSame(['totp', 'passkey'], $c['factors']);
        self::assertSame('2026-12-13T11:00:00Z', $c['expiresAt']);

        $fox->submitOldCode('chg_1', '111111'); // deprecated, legacy changes only
        self::assertSame(['passkeyToken' => 'pkt_1', 'options' => ['publicKey' => ['challenge' => 'x']]], $fox->passkeyOptionsForChange('chg_1'));
        $fox->submitFactor('chg_1', ['recoveryCode' => 'abcd-efgh']);
        self::assertSame(['status' => 'code_sent'], $fox->resendIdentifierChangeCode('chg_1'));
        $applied = $fox->confirmIdentifierChange('chg_1', ['code' => '222222']);
        self::assertSame('+905329999999', $applied['user']?->phone);
        self::assertSame('+905329999999', $fox->user()?->phone, 'the stored user is updated');
        self::assertCount(3, $applied['identifiers']);
        $fox->cancelIdentifierChange('chg_1');
        self::assertCount(3, $fox->makeIdentifierPrimary('idn_3')['identifiers']);
        self::assertSame('dsp_1', $fox->disputeIdentifierChange(['token' => 'dsp_tok'])['dispute_id']);
        $fox->restoreIdentifierDispute('dsp_1', ['totp' => '333333']);

        self::assertSame([
            ['GET /v1/client/identifiers', [], 'Bearer at1'],
            ['POST /v1/client/identifiers/changes', ['action' => 'change', 'kind' => 'phone', 'identifier_id' => 'idn_1', 'value' => '+905329999999'], 'Bearer at1'],
            ['POST /v1/client/identifiers/changes/chg_1/old_code', ['code' => '111111'], 'Bearer at1'],
            ['POST /v1/client/identifiers/changes/chg_1/passkey/options', [], 'Bearer at1'],
            ['POST /v1/client/identifiers/changes/chg_1/factor', ['recovery_code' => 'abcd-efgh'], 'Bearer at1'],
            ['POST /v1/client/identifiers/changes/chg_1/resend', [], 'Bearer at1'],
            ['POST /v1/client/identifiers/changes/chg_1/confirm', ['code' => '222222'], 'Bearer at1'],
            ['DELETE /v1/client/identifiers/changes/chg_1', [], 'Bearer at1'],
            ['POST /v1/client/identifiers/idn_3/primary', [], 'Bearer at1'],
            ['POST /v1/client/identifiers/dispute', ['token' => 'dsp_tok'], ''],
            ['POST /v1/client/identifiers/disputes/dsp_1/restore', ['totp' => '333333'], 'Bearer at1'],
        ], $seen);
    }

    public function testIdentifierChangeErrorsAndChecks(): void
    {
        $f = self::fake([
            'POST /v1/client/sign_in' => [200, array_merge(['user' => self::phoneUser()], Fixtures::pair(1))],
            'POST /v1/client/identifiers/changes' => [403, ['error' => ['code' => 'strong_factor_required', 'message' => 'Turn on an authenticator app.', 'details' => ['factors' => ['totp', 'passkey', 'recovery_code']]]]],
            'DELETE /v1/client/identifiers/changes/chg_9' => [423, ['error' => ['code' => 'identifiers_frozen', 'message' => 'Frozen.']]],
        ]);
        $fox = new FoxLogin(['publishableKey' => 'pk_live_eu_x', 'httpClient' => $f->client]);
        self::assertSame('signed_out', self::code(fn () => Identifiers::listIdentifiers($fox)));
        $fox->signIn(['email' => 'a@b.com', 'password' => 'pw']);
        try {
            Identifiers::startIdentifierChange($fox, ['action' => 'add', 'kind' => 'email', 'value' => 'new@example.com']);
            self::fail('Expected strong_factor_required.');
        } catch (FoxLoginError $e) {
            self::assertTrue($e->is(FoxLoginError::STRONG_FACTOR_REQUIRED));
            self::assertSame(403, $e->getStatus());
            self::assertSame(['totp', 'passkey', 'recovery_code'], $e->getDetails()['factors']);
        }
        self::assertSame(FoxLoginError::IDENTIFIERS_FROZEN, self::code(fn () => Identifiers::cancelIdentifierChange($fox, 'chg_9')));
        self::assertSame(FoxLoginError::INVALID_PHONE, self::code(fn () => Identifiers::startIdentifierChange($fox, ['action' => 'add', 'kind' => 'phone', 'value' => '0532'])));
        self::assertSame('invalid_field', self::code(fn () => Identifiers::submitFactor($fox, 'chg_1', ['totp' => '1', 'recoveryCode' => '2'])));
        self::assertSame('invalid_field', self::code(fn () => Identifiers::submitFactor($fox, 'chg_1', [])));
    }

    public function testProfileIdentifierChangeNeeds2fa(): void
    {
        $details = ['field' => 'phone', 'factors' => ['totp'], 'steps' => ['factor', 'new_code']];
        $f = self::fake([
            'POST /v1/client/sign_in' => [200, array_merge(['user' => self::phoneUser()], Fixtures::pair(1))],
            'PATCH /v1/client/profile' => [409, ['error' => ['code' => 'identifier_change_2fa_required', 'message' => 'Change it with a second factor.', 'details' => $details]]],
        ]);
        $fox = new FoxLogin(['publishableKey' => 'pk_live_eu_x', 'httpClient' => $f->client]);
        $fox->signIn(['email' => 'a@b.com', 'password' => 'pw']);
        try {
            $fox->updateProfile(['profile' => ['phone' => '+905321234567']]);
            self::fail('Expected identifier_change_2fa_required.');
        } catch (FoxLoginError $e) {
            self::assertTrue($e->is(FoxLoginError::IDENTIFIER_CHANGE_2FA_REQUIRED));
            self::assertSame('identifier_change_2fa_required', $e->getErrorCode());
            self::assertSame(409, $e->getStatus());
            self::assertSame($details, $e->getDetails());
        }
    }

    public function testIdentifierCallsWorkWithTheRequirementsToken(): void
    {
        $auth = [];
        $f = self::fake([
            'POST /v1/client/sign_in' => [200, self::requirementsAnswer()],
            'GET /v1/client/identifiers' => static function (RequestInterface $r) use (&$auth): array {
                $auth[] = $r->getHeaderLine('Authorization');
                return [200, ['identifiers' => [], 'factors' => [], 'frozen' => false]];
            },
        ]);
        $fox = new FoxLogin(['publishableKey' => 'pk_live_eu_x', 'httpClient' => $f->client]);
        $fox->signIn(['email' => 'a@b.com', 'password' => 'pw']);
        $fox->listIdentifiers();
        self::assertSame(['Bearer rq1'], $auth);
    }

    // ---- Token verification ----

    public function testATokenWithReqIsRefusedWithRequirementsPending(): void
    {
        TokenVerifier::clearCache();
        $pair = sodium_crypto_sign_keypair();
        $jwks = ['keys' => [['kty' => 'OKP', 'crv' => 'Ed25519', 'kid' => 'k1', 'alg' => 'EdDSA', 'use' => 'sig', 'x' => rtrim(strtr(base64_encode(sodium_crypto_sign_publickey($pair)), '+/', '-_'), '=')]]];
        $now = time();
        $claims = ['iss' => TokenVerifier::ISSUER, 'sub' => 'usr_eu_1', 'rgn' => 'EU', 'app' => 'app_1', 'sid' => 'ses_1', 'labels' => [], 'iat' => $now, 'exp' => $now + 600];
        $sign = static fn (array $c): string => JWT::encode($c, base64_encode(sodium_crypto_sign_secretkey($pair)), 'EdDSA', 'k1');

        $full = TokenVerifier::verifyToken($sign($claims + ['phone_number' => '+905321234567', 'preferred_username' => 'ece']), ['keys' => $jwks, 'multiApp' => true]);
        self::assertSame('ece', $full->preferredUsername);
        self::assertNull($full->email);

        try {
            TokenVerifier::verifyToken($sign($claims + ['req' => ['data_required']]), ['keys' => $jwks, 'multiApp' => true]);
            self::fail('Expected requirements_pending.');
        } catch (FoxLoginError $e) {
            self::assertSame(FoxLoginError::REQUIREMENTS_PENDING, $e->getErrorCode());
            self::assertSame(403, $e->getStatus());
            self::assertSame(['requirements' => ['data_required']], $e->getDetails());
        }

        // An empty req is a full token.
        self::assertSame('usr_eu_1', TokenVerifier::verifyToken($sign($claims + ['req' => []]), ['keys' => $jwks, 'multiApp' => true])->sub);
    }

    public function testRemoteVerificationAlsoRefusesReq(): void
    {
        $http = new MockHttp();
        $server = new FoxLoginServer(['secretKey' => 'sk_live_eu_x', 'httpClient' => $http->client, 'baseUrl' => 'https://api.test']);
        $http->queue(200, ['valid' => true, 'alg' => 'EdDSA', 'claims' => ['sub' => 'usr_eu_1', 'req' => ['verification_required']]]);
        self::assertSame(FoxLoginError::REQUIREMENTS_PENDING, self::code(fn () => $server->verifyToken('app_1', 'tok')));
    }

    // ---- Server calls ----

    public function testCreateUserWithAPhoneAndAUsername(): void
    {
        $http = new MockHttp();
        $server = new FoxLoginServer(['secretKey' => 'sk_live_eu_x', 'httpClient' => $http->client, 'baseUrl' => 'https://api.test']);
        $http->queue(201, self::phoneUser());
        $user = $server->createUser('app_1', ['phone' => '+905321234567', 'phoneVerified' => true, 'username' => 'ece', 'country' => 'TR']);
        self::assertNull($user->email);
        self::assertSame([
            'phone' => '+905321234567', 'username' => 'ece', 'country' => 'TR', 'name' => null, 'labels' => [], 'password' => null, 'phone_verified' => true,
        ], $http->lastRequestBody());

        self::assertSame(FoxLoginError::MISSING_IDENTIFIER, self::code(fn () => $server->createUser('app_1', ['country' => 'TR'])));
    }

    public function testUpdateUserListUsersAndSetLabels(): void
    {
        $http = new MockHttp();
        $server = new FoxLoginServer(['secretKey' => 'sk_live_eu_x', 'httpClient' => $http->client, 'baseUrl' => 'https://api.test']);

        $http->queue(200, self::phoneUser());
        $server->updateUser('app_1', 'usr_eu_1', ['name' => 'Ece', 'profile' => ['company' => 'Anka']]);
        self::assertSame('PATCH', $http->lastRequest()?->getMethod());
        self::assertSame(['name' => 'Ece', 'profile' => ['company' => 'Anka']], $http->lastRequestBody());

        $http->queue(409, ['error' => ['code' => 'identifier_change_required', 'message' => 'Use the identifier endpoints.', 'details' => ['field' => 'email']]]);
        self::assertSame(FoxLoginError::IDENTIFIER_CHANGE_REQUIRED, self::code(fn () => $server->updateUser('app_1', 'usr_eu_1', ['name' => 'x'])));

        $http->queue(200, ['data' => [self::phoneUser()], 'next_cursor' => 'c2', 'has_more' => true, 'partial' => false]);
        $page = $server->listUsers('app_1', ['emailVerified' => false, 'phoneVerified' => false, 'limit' => 10]);
        self::assertSame('email_verified=false&phone_verified=false&limit=10', $http->lastRequest()?->getUri()->getQuery());
        self::assertSame('/v1/applications/app_1/users', $http->lastRequest()?->getUri()->getPath());
        self::assertNull($page['data'][0]->email);
        self::assertSame('c2', $page['nextCursor']);
        self::assertTrue($page['hasMore']);

        $http->queue(200, ['store' => 'kadikoy', 'roles' => ['owner']]);
        self::assertSame(['store' => 'kadikoy', 'roles' => ['owner']], $server->setLabels('app_1', 'usr_eu_1', ['store' => 'kadikoy', 'roles' => ['owner']]));
        self::assertSame('PUT', $http->lastRequest()?->getMethod());
        self::assertSame('/v1/applications/app_1/users/usr_eu_1/labels', $http->lastRequest()?->getUri()->getPath());
        self::assertSame('{"store":"kadikoy","roles":["owner"]}', (string) $http->lastRequest()?->getBody());

        $http->queue(200, []);
        $server->setLabels('app_1', 'usr_eu_1', []);
        self::assertSame('{}', (string) $http->lastRequest()?->getBody(), 'no labels is an empty object');
    }

    public function testOwnerIdentifierEndpoints(): void
    {
        $seen = [];
        $ident = self::phoneUser()['identifiers'][0];
        $rec = static function (int $status, ?array $answer) use (&$seen): \Closure {
            return static function (RequestInterface $r) use ($status, $answer, &$seen): array {
                $seen[] = [$r->getMethod() . ' ' . $r->getUri()->getPath(), self::body($r)];
                return [$status, $answer];
            };
        };
        $f = self::fake([
            'GET /v1/applications/app_1/users/usr_eu_1/identifiers' => $rec(200, ['identifiers' => self::phoneUser()['identifiers']]),
            'POST /v1/applications/app_1/users/usr_eu_1/identifiers' => $rec(201, $ident),
            'PATCH /v1/applications/app_1/users/usr_eu_1/identifiers/idn_1' => $rec(202, ['status' => 'approval_requested', 'request' => ['id' => 'apr_1', 'status' => 'pending']]),
            'DELETE /v1/applications/app_1/users/usr_eu_1/identifiers/idn_1' => $rec(409, ['error' => ['code' => 'last_identifier', 'message' => 'Last one.']]),
            'DELETE /v1/applications/app_1/users/usr_eu_1/identifiers/idn_3' => $rec(204, null),
            'POST /v1/applications/app_1/users/usr_eu_1/unfreeze' => $rec(200, ['user' => self::phoneUser()]),
        ]);
        $server = new FoxLoginServer(['secretKey' => 'sk_live_eu_x', 'httpClient' => $f->client, 'baseUrl' => 'https://api.test']);

        self::assertCount(3, $server->listUserIdentifiers('app_1', 'usr_eu_1'));
        $added = $server->addUserIdentifier('app_1', 'usr_eu_1', ['kind' => 'phone', 'value' => '+905321234567']);
        self::assertSame('applied', $added['status']);
        self::assertSame('idn_1', $added['identifier']?->id);
        $patched = $server->updateUserIdentifier('app_1', 'usr_eu_1', 'idn_1', ['value' => '+905329999999']);
        self::assertSame(['status' => 'approval_requested', 'request' => ['id' => 'apr_1', 'status' => 'pending']], $patched);
        self::assertSame(FoxLoginError::LAST_IDENTIFIER, self::code(fn () => $server->deleteUserIdentifier('app_1', 'usr_eu_1', 'idn_1')));
        self::assertSame('applied', $server->deleteUserIdentifier('app_1', 'usr_eu_1', 'idn_3')['status']);
        self::assertSame('usr_eu_1', $server->unfreezeUser('app_1', 'usr_eu_1')['user']?->id);

        self::assertSame([
            ['GET /v1/applications/app_1/users/usr_eu_1/identifiers', []],
            ['POST /v1/applications/app_1/users/usr_eu_1/identifiers', ['kind' => 'phone', 'value' => '+905321234567']],
            ['PATCH /v1/applications/app_1/users/usr_eu_1/identifiers/idn_1', ['value' => '+905329999999']],
            ['DELETE /v1/applications/app_1/users/usr_eu_1/identifiers/idn_1', []],
            ['DELETE /v1/applications/app_1/users/usr_eu_1/identifiers/idn_3', []],
            ['POST /v1/applications/app_1/users/usr_eu_1/unfreeze', []],
        ], $seen);
    }

    public function testVerifyLink(): void
    {
        $f = self::fake([
            'POST /v1/links/verify' => static function (RequestInterface $r): array {
                $b = self::body($r);
                if (($b['expect_user_id'] ?? null) === 'usr_gone') {
                    return [410, ['error' => ['code' => 'link_stale', 'message' => 'This link is no longer valid.']]];
                }
                return [200, ['valid' => true, 'user_id' => 'usr_eu_1', 'identifier' => 'a@b.com', 'echo' => $b, 'auth' => $r->getHeaderLine('Authorization')]];
            },
        ]);
        $server = new FoxLoginServer(['secretKey' => 'sk_live_eu_x', 'httpClient' => $f->client, 'baseUrl' => 'https://api.test']);
        self::assertSame(
            ['valid' => true, 'userId' => 'usr_eu_1', 'identifier' => 'a@b.com'],
            $server->verifyLink('mlk_1', ['expectEmail' => 'a@b.com', 'expectUserId' => 'usr_eu_1'])
        );
        $last = $f->calls[count($f->calls) - 1];
        self::assertSame('api.test/v1/links/verify', $last->getUri()->getHost() . $last->getUri()->getPath());
        self::assertSame(['token' => 'mlk_1', 'expect_email' => 'a@b.com', 'expect_user_id' => 'usr_eu_1'], self::body($last));
        self::assertSame('Bearer sk_live_eu_x', $last->getHeaderLine('Authorization'));

        try {
            $server->verifyLink('mlk_1', ['expectUserId' => 'usr_gone']);
            self::fail('Expected link_stale.');
        } catch (FoxLoginError $e) {
            self::assertTrue($e->is(FoxLoginError::LINK_STALE));
            self::assertSame(410, $e->getStatus());
        }
    }
}
