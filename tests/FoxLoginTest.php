<?php

declare(strict_types=1);

namespace FoxLogin\Tests;

use FoxLogin\FoxLogin;
use FoxLogin\FoxLoginError;
use FoxLogin\Validate;
use GuzzleHttp\Psr7\Response;
use Psr\Http\Message\RequestInterface;
use PHPUnit\Framework\TestCase;

final class FoxLoginTest extends TestCase
{
    public function testRegionComesFromThePublishableKey(): void
    {
        self::assertSame('tr', FoxLogin::regionFromPublishableKey('pk_live_tr_abc'));

        $fox = new FoxLogin(['publishableKey' => 'pk_live_eu_x']);
        self::assertSame('https://eu.auth.foxlogin.app', $fox->baseUrl);

        $this->expectException(FoxLoginError::class);
        FoxLogin::regionFromPublishableKey('pk_live_abc');
    }

    public function testSignInStoresTheSessionAndSendsThePublishableKey(): void
    {
        $http = new MockHttp();
        $http->queue(200, array_merge(['user' => Fixtures::user()], Fixtures::pair(1)));

        $fox = new FoxLogin(['publishableKey' => 'pk_live_eu_x', 'httpClient' => $http->client]);
        $states = [];
        $fox->onChange(static function (array $state) use (&$states): void {
            $states[] = $state['status'];
        });

        $result = $fox->signIn(['email' => 'a@b.com', 'password' => 'pw']);
        self::assertSame('signed_in', $result['status']);
        self::assertSame('usr_eu_1', $result['user']->id);
        self::assertSame('pk_live_eu_x', $http->lastRequest()->getHeaderLine('X-Fox-Publishable-Key'));
        self::assertSame('at1', $fox->getToken());
        self::assertSame(['signed_in'], $states);
    }

    public function testRepeatedGetTokenCallsReuseOneRefresh(): void
    {
        $http = new MockHttp();
        $http->queue(200, array_merge(['user' => Fixtures::user()], Fixtures::pair(1, 30)));
        $http->queue(200, Fixtures::pair(2));

        $fox = new FoxLogin(['publishableKey' => 'pk_live_eu_x', 'httpClient' => $http->client]);
        $fox->signIn(['email' => 'a@b.com', 'password' => 'pw']);

        // PHP runs synchronously (no fibers/promises in this SDK), so "concurrent" callers are
        // modelled as repeated calls once the token is already stale: only one HTTP refresh call
        // is made no matter how many times getToken() is invoked back to back.
        $tokens = [$fox->getToken(), $fox->getToken(), $fox->getToken()];
        self::assertSame(['at2', 'at2', 'at2'], $tokens);

        $refreshCalls = array_filter(
            $http->requests,
            static fn (array $entry): bool => $entry['request']->getUri()->getPath() === '/v1/client/token'
        );
        self::assertCount(1, $refreshCalls);
    }

    public function testInvalidRefreshTokenSignsOut(): void
    {
        $http = new MockHttp();
        $http->queue(200, array_merge(['user' => Fixtures::user()], Fixtures::pair(1, 1)));
        $http->queue(401, ['error' => ['code' => 'invalid_refresh_token', 'message' => 'x']]);

        $fox = new FoxLogin(['publishableKey' => 'pk_live_eu_x', 'httpClient' => $http->client]);
        $fox->signIn(['email' => 'a@b.com', 'password' => 'pw']);

        self::assertNull($fox->getToken());
        self::assertSame('signed_out', $fox->state()['status']);
    }

    public function testErrorsCarryCodeStatusAndRetryAfter(): void
    {
        $http = new MockHttp();
        $http->queue(429, ['error' => ['code' => 'rate_limited', 'message' => 'slow', 'retryable' => true]], ['Retry-After' => '60']);

        $fox = new FoxLogin(['publishableKey' => 'pk_live_tr_x', 'httpClient' => $http->client]);

        try {
            $fox->signIn(['email' => 'a@b.com', 'password' => 'pw']);
            self::fail('Expected a FoxLoginError.');
        } catch (FoxLoginError $e) {
            self::assertSame('rate_limited', $e->getErrorCode());
            self::assertSame(60, $e->getRetryAfter());
            self::assertSame(429, $e->getStatus());
            self::assertTrue($e->isRetryable());
        }
    }

    public function testSignUpAlwaysReportsVerificationSent(): void
    {
        $http = new MockHttp();
        $http->queue(202, ['status' => 'verification_sent']);

        $fox = new FoxLogin(['publishableKey' => 'pk_live_eu_x', 'httpClient' => $http->client]);
        $result = $fox->signUp(['email' => 'a@b.com', 'password' => 'pw', 'country' => 'DE']);
        self::assertSame('verification_sent', $result['status']);
    }

    public function testPasswordlessAndResetCallsHitTheRightPathsAndStoreTheSession(): void
    {
        $http = new MockHttp();
        $http->queue(202, ['status' => 'code_sent']);
        $http->queue(200, array_merge(['user' => Fixtures::user()], Fixtures::pair(7)));
        $http->queue(202, ['status' => 'code_sent']);
        $http->queue(200, array_merge(['user' => Fixtures::user()], Fixtures::pair(8)));

        $fox = new FoxLogin(['publishableKey' => 'pk_live_tr_x', 'httpClient' => $http->client]);

        self::assertSame('code_sent', $fox->sendSignInCode(['email' => 'a@b.com'])['status']);
        $fox->signInWithCode(['email' => 'a@b.com', 'code' => '123456']);
        self::assertSame('at7', $fox->getToken());

        self::assertSame('code_sent', $fox->startPasswordReset(['email' => 'a@b.com'])['status']);
        $fox->confirmPasswordReset(['email' => 'a@b.com', 'code' => '654321', 'password' => 'new-password']);
        self::assertSame('at8', $fox->getToken());

        $paths = array_map(
            static fn (array $entry): string => $entry['request']->getUri()->getPath(),
            $http->requests
        );
        self::assertSame([
            '/v1/client/sign_in/email_code',
            '/v1/client/sign_in/email_code/verify',
            '/v1/client/password_reset',
            '/v1/client/password_reset/confirm',
        ], $paths);
    }

    public function testMfaRequiredIsReturnedNothingStoredAndVerifyMfaFinishesSignIn(): void
    {
        $http = new MockHttp();
        $http->queue(200, ['status' => 'mfa_required', 'mfa_token' => 'mfa_abc']);
        $http->queue(200, array_merge(['user' => Fixtures::user()], Fixtures::pair(9)));

        $fox = new FoxLogin(['publishableKey' => 'pk_live_eu_x', 'httpClient' => $http->client]);

        $result = $fox->signIn(['email' => 'a@b.com', 'password' => 'pw']);
        self::assertSame(['status' => 'mfa_required', 'mfaToken' => 'mfa_abc'], $result);
        self::assertSame('signed_out', $fox->state()['status']);

        $user = $fox->verifyMfa(['mfaToken' => $result['mfaToken'], 'code' => '123456']);
        self::assertSame('usr_eu_1', $user->id);
        self::assertSame('at9', $fox->getToken());

        self::assertSame('mfa_abc', $http->lastRequestBody()['mfa_token'] ?? null);
    }

    public function testBaseUrlCanBeOverridden(): void
    {
        $fox = new FoxLogin(['publishableKey' => 'pk_live_eu_x', 'baseUrl' => 'https://custom.example']);
        self::assertSame('https://custom.example', $fox->baseUrl);
    }

    public function testGoogleStartUrlCodeExchangeCountryStepAndAppConfig(): void
    {
        $http = new MockHttp();
        $http->queue(200, array_merge(['user' => Fixtures::user()], Fixtures::pair(7)));
        $http->queue(200, array_merge(['user' => array_merge(Fixtures::user(), ['country' => 'TR', 'profile' => ['username' => 'ayse']])], Fixtures::pair(8)));
        $http->appConfig = [
            'id' => 'app_1', 'name' => 'A', 'region' => 'EU',
            'sign_in' => ['password' => true, 'email_code' => false],
            'providers' => ['google' => ['enabled' => true]],
            'user_fields' => ['fields' => ['username' => ['mode' => 'required', 'editable' => true]], 'custom' => []],
            'country_restriction' => ['mode' => 'all', 'countries' => []],
        ];
        $fox = new FoxLogin(['publishableKey' => 'pk_live_eu_x', 'httpClient' => $http->client]);

        $url = $fox->googleSignInUrl(['redirectUri' => 'https://a.example/cb', 'state' => 's1', 'codeChallenge' => 'c1', 'country' => 'TR']);
        $parts = parse_url($url);
        self::assertSame('https://eu.auth.foxlogin.app/v1/oauth/google/start', $parts['scheme'] . '://' . $parts['host'] . $parts['path']);
        parse_str($parts['query'], $query);
        self::assertSame(['publishable_key' => 'pk_live_eu_x', 'redirect_uri' => 'https://a.example/cb', 'state' => 's1', 'code_challenge' => 'c1', 'code_challenge_method' => 'S256', 'country' => 'TR'], $query);
        self::assertStringContainsString('code_challenge_method=S256', $fox->googleSignInUrl(['redirectUri' => 'https://a.example/cb']));

        $fox->getAppConfig(); // cached from here on, so the region lookups below send nothing
        self::assertSame('signed_in', $fox->exchangeGoogleCode('fx1')['status']);
        self::assertSame('/v1/client/oauth/token', $http->lastRequest()->getUri()->getPath());
        self::assertSame(['code', 'code_verifier'], array_keys($http->lastRequestBody()));
        self::assertSame('at7', $fox->getToken());

        $result = $fox->completeGoogleSignUp(['ticket' => 'fxc_1', 'country' => 'TR']);
        self::assertSame('TR', $result['user']->country);
        self::assertSame(['username' => 'ayse'], $result['user']->profile);
        self::assertSame(['ticket' => 'fxc_1', 'country' => 'TR'], $http->lastRequestBody());

        $app = $fox->getAppConfig();
        // Fetched once and cached.
        $appCalls = array_values(array_filter(
            $http->requests,
            static fn (array $entry): bool => $entry['request']->getUri()->getPath() === '/v1/client/app'
        ));
        self::assertCount(1, $appCalls);
        self::assertSame('GET', $appCalls[0]['request']->getMethod());
        self::assertSame('pk_live_eu_x', $appCalls[0]['request']->getHeaderLine('X-Fox-Publishable-Key'));
        self::assertFalse($app->signIn['email_code']);
        self::assertSame('required', $app->fieldMode('username'));
        self::assertSame('off', $app->fieldMode('phone'));
    }

    public function testSignUpSendsProfileAndFieldErrorsExposeDetails(): void
    {
        $http = new MockHttp();
        $http->queue(202, ['status' => 'verification_sent']);
        $http->queue(409, ['error' => ['code' => 'field_taken', 'message' => 'Taken', 'details' => ['field' => 'username']]]);
        $fox = new FoxLogin(['publishableKey' => 'pk_live_eu_x', 'httpClient' => $http->client]);

        $fox->signUp(['email' => 'a@b.com', 'password' => 'pw', 'country' => 'TR', 'profile' => ['username' => 'ayse', 'plan' => 'pro']]);
        self::assertSame(['username' => 'ayse', 'plan' => 'pro'], $http->lastRequestBody()['profile']);

        try {
            $fox->signUp(['email' => 'b@b.com', 'password' => 'pw', 'country' => 'TR', 'profile' => ['username' => 'taken']]);
            self::fail('expected FoxLoginError');
        } catch (FoxLoginError $e) {
            self::assertSame(409, $e->getStatus());
            self::assertSame('field_taken', $e->getErrorCode());
            self::assertSame('username', $e->getDetails()['field']);
        }
    }

    public function testProfileReadAndUpdateWithTheAccessToken(): void
    {
        $http = new MockHttp();
        $http->queue(200, array_merge(['user' => Fixtures::user()], Fixtures::pair(1)));
        $http->queue(200, array_merge(Fixtures::user(), ['profile' => ['username' => 'a']]));
        $http->queue(200, array_merge(Fixtures::user(), ['name' => 'Ece', 'profile' => ['username' => 'ece']]));
        $fox = new FoxLogin(['publishableKey' => 'pk_live_eu_x', 'httpClient' => $http->client]);

        try {
            $fox->getProfile();
            self::fail('expected FoxLoginError');
        } catch (FoxLoginError $e) {
            self::assertSame('signed_out', $e->getErrorCode());
            self::assertSame(401, $e->getStatus());
        }

        $fox->signIn(['email' => 'a@b.com', 'password' => 'pw']);
        self::assertSame(['username' => 'a'], $fox->getProfile()->profile);
        self::assertSame('GET', $http->lastRequest()->getMethod());

        $states = [];
        $fox->onChange(static function (array $state) use (&$states): void {
            $states[] = $state['user']->name ?? null;
        });
        $user = $fox->updateProfile(['name' => 'Ece', 'profile' => ['username' => 'ece']]);
        self::assertSame('Ece', $user->name);
        self::assertSame(['username' => 'ece'], $fox->user()?->profile);
        self::assertSame(['Ece'], $states);

        $request = $http->lastRequest();
        self::assertSame('PATCH', $request->getMethod());
        self::assertSame('https://eu.auth.foxlogin.app/v1/client/profile', (string) $request->getUri());
        self::assertSame('Bearer at1', $request->getHeaderLine('Authorization'));
        self::assertSame(['name' => 'Ece', 'profile' => ['username' => 'ece']], $http->lastRequestBody());
    }

    /**
     * A two-region server: TR users live at tr.auth.foxlogin.app, everyone else at eu. Sign-up
     * at the wrong region answers 409 wrong_region; sign-in at the wrong region fails.
     *
     * @param array<string, mixed> $appConfig
     */
    private static function twoRegions(MockHttp $http, array $appConfig): void
    {
        $tr = array_merge(Fixtures::user(), ['id' => 'usr_tr_1', 'region' => 'TR', 'country' => 'TR']);
        $json = static fn (int $status, ?array $body): Response => new Response(
            $status,
            [],
            $body !== null ? json_encode($body, JSON_THROW_ON_ERROR) : null
        );
        $http->router = static function (RequestInterface $request) use ($tr, $json, $appConfig): Response {
            $path = $request->getUri()->getPath();
            $atTr = str_starts_with($request->getUri()->getHost(), 'tr.');
            $body = json_decode((string) $request->getBody(), true);
            switch ($path) {
                case '/v1/client/app':
                    return $json(200, $appConfig);
                case '/v1/client/sign_up':
                    return $atTr
                        ? $json(202, ['status' => 'verification_sent'])
                        : $json(409, ['error' => ['code' => 'wrong_region', 'message' => 'x', 'details' => ['region' => 'TR', 'host' => 'https://tr.auth.foxlogin.app']]]);
                case '/v1/client/sign_up/verify':
                case '/v1/client/sign_in':
                    return $atTr
                        ? $json(200, array_merge(['user' => $tr], Fixtures::pair(3)))
                        : $json(401, ['error' => ['code' => 'invalid_credentials', 'message' => 'x']]);
                case '/v1/client/locate':
                    $isTr = str_ends_with((string) $body['email'], '.tr');
                    return $json(200, ['region' => $isTr ? 'TR' : 'EU', 'host' => $isTr ? 'https://tr.auth.foxlogin.app' : 'https://eu.auth.foxlogin.app']);
                case '/v1/client/token':
                    return $json(200, Fixtures::pair(4));
                case '/v1/client/sign_out':
                    return $json(204, null);
            }
            return $json(404, ['error' => ['code' => 'not_found', 'message' => 'x']]);
        };
    }

    public function testMultiRegionSignUpGoesToTheCountrysRegionSignInToTheAddresssRegion(): void
    {
        $http = new MockHttp();
        self::twoRegions($http, ['regions' => [
            'hosts' => ['EU' => 'https://eu.auth.foxlogin.app', 'TR' => 'https://tr.auth.foxlogin.app'],
            'countries' => ['TR' => 'TR'],
            'default' => 'EU',
        ]]);
        $fox = new FoxLogin(['publishableKey' => 'pk_live_eu_x', 'httpClient' => $http->client]);
        self::assertSame('TR', $fox->regionForCountry('tr'));
        self::assertSame('EU', $fox->regionForCountry('DE'));

        $fox->signUp(['email' => 'ayse@anka.com.tr', 'password' => 'correct horse battery', 'country' => 'tr']);
        self::assertContains('tr.auth.foxlogin.app/v1/client/sign_up', $http->hostPaths());
        self::assertNotContains('eu.auth.foxlogin.app/v1/client/sign_up', $http->hostPaths(), 'never sent to the wrong region');

        $fox->verifySignUp(['email' => 'ayse@anka.com.tr', 'code' => '123456']);
        self::assertContains('tr.auth.foxlogin.app/v1/client/sign_up/verify', $http->hostPaths());
        self::assertNotContains('eu.auth.foxlogin.app/v1/client/locate', $http->hostPaths(), 'the sign-up host is remembered');
        self::assertSame('TR', $fox->user()?->region);

        $fox->refresh();
        self::assertContains('tr.auth.foxlogin.app/v1/client/token', $http->hostPaths(), "refresh at the session's region");
        $fox->signOut();
        self::assertContains('tr.auth.foxlogin.app/v1/client/sign_out', $http->hostPaths());

        $fresh = new FoxLogin(['publishableKey' => 'pk_live_eu_x', 'httpClient' => $http->client]);
        $fresh->signIn(['email' => 'ayse@anka.com.tr', 'password' => 'correct horse battery']);
        self::assertContains('eu.auth.foxlogin.app/v1/client/locate', $http->hostPaths());
        self::assertSame('usr_tr_1', $fresh->user()?->id);
        self::assertSame('tr.auth.foxlogin.app/v1/client/sign_in', $http->hostPaths()[count($http->hostPaths()) - 2]);

        $count = count($http->requests);
        try {
            $fresh->signUp(['email' => 'not-an-email', 'password' => str_repeat('x', 10), 'country' => 'DE']);
            self::fail('expected FoxLoginError');
        } catch (FoxLoginError $e) {
            self::assertSame('invalid_email', $e->getErrorCode());
            self::assertSame(0, $e->getStatus());
            self::assertSame(['field' => 'email'], $e->getDetails());
        }
        try {
            $fresh->signUp(['email' => 'a@b.co', 'password' => str_repeat('x', 10), 'country' => 'DE', 'profile' => ['phone' => '0532 123']]);
            self::fail('expected FoxLoginError');
        } catch (FoxLoginError $e) {
            self::assertSame('invalid_field', $e->getErrorCode());
            self::assertSame('phone', $e->getDetails()['field']);
        }
        self::assertCount($count, $http->requests, 'rejected before anything is sent');
    }

    public function testSignUpRetriesOnceAtTheRegionNamedByWrongRegion(): void
    {
        $http = new MockHttp();
        // No region map in the app config: CY falls back to EU, but this server keeps the
        // address in TR and answers wrong_region with the TR host.
        self::twoRegions($http, []);
        $fox = new FoxLogin([
            'publishableKey' => 'pk_live_eu_x',
            'httpClient' => $http->client,
            'regionHosts' => ['eu' => 'https://eu.auth.foxlogin.app/'],
        ]);

        $fox->signUp(['email' => 'ayse@anka.com.tr', 'password' => 'correct horse battery', 'country' => 'CY']);
        self::assertSame([
            'eu.auth.foxlogin.app/v1/client/app',
            'eu.auth.foxlogin.app/v1/client/sign_up',
            'tr.auth.foxlogin.app/v1/client/sign_up',
        ], $http->hostPaths());

        $fox->verifySignUp(['email' => 'ayse@anka.com.tr', 'code' => '123456']);
        self::assertSame('tr.auth.foxlogin.app/v1/client/sign_up/verify', $http->hostPaths()[3]);
    }

    public function testGoogleCodeIsExchangedAtFoxRegionAndMfaIsVerifiedWhereItWasIssued(): void
    {
        $http = new MockHttp();
        $http->queue(200, array_merge(['user' => array_merge(Fixtures::user(), ['region' => 'TR'])], Fixtures::pair(1)));
        $http->queue(200, ['status' => 'mfa_required', 'mfa_token' => 'mfa_tr']);
        $http->queue(200, array_merge(['user' => array_merge(Fixtures::user(), ['region' => 'TR'])], Fixtures::pair(2)));
        $http->queue(200, Fixtures::pair(3));
        $fox = new FoxLogin([
            'publishableKey' => 'pk_live_eu_x',
            'httpClient' => $http->client,
            'regionHosts' => ['TR' => 'http://localhost:8082'],
        ]);

        $fox->exchangeGoogleCode('fx1', 'tr');
        self::assertSame('http://localhost:8082/v1/client/oauth/token', (string) $http->lastRequest()->getUri());

        $result = $fox->exchangeGoogleCode('fx2', 'tr');
        self::assertSame('mfa_required', $result['status']);
        $fox->verifyMfa(['mfaToken' => 'mfa_tr', 'code' => '123456']);
        self::assertSame('http://localhost:8082/v1/client/sign_in/mfa', (string) $http->lastRequest()->getUri());

        $fox->refresh();
        self::assertSame('http://localhost:8082/v1/client/token', (string) $http->lastRequest()->getUri());
    }

    public function testCheckAvailability(): void
    {
        $http = new MockHttp();
        $http->queue(200, ['field' => 'phone', 'value' => '+905321234567', 'available' => true]);
        $fox = new FoxLogin(['publishableKey' => 'pk_live_eu_x', 'httpClient' => $http->client]);

        $result = $fox->checkAvailability(['field' => 'phone', 'value' => '+90 532 123 45 67']);
        self::assertTrue($result['available']);
        self::assertSame('+905321234567', $result['value']);
        self::assertSame('https://eu.auth.foxlogin.app/v1/client/check', (string) $http->lastRequest()->getUri());
        self::assertSame(['field' => 'phone', 'value' => '+90 532 123 45 67'], $http->lastRequestBody());
    }

    public function testValidators(): void
    {
        self::assertTrue(Validate::isValidEmail('ayse@anka.com.tr'));
        self::assertFalse(Validate::isValidEmail('ayse@anka'));
        self::assertFalse(Validate::isValidEmail('a b@c.de'));
        self::assertFalse(Validate::isValidEmail('a@b..co'));
        self::assertSame('+905321234567', Validate::normalizePhone('+90 (532) 123-45-67'));
        self::assertFalse(Validate::isValidPhone('05321234567'), 'needs + and the country code');
        self::assertTrue(Validate::isValidPhone('+1 415 555 2671'));
        self::assertTrue(Validate::isValidUsername('ece_k'));
        self::assertFalse(Validate::isValidUsername('ec'));
        self::assertFalse(Validate::isValidUsername('a@b'));
    }
    public function testTwoFactorRequiredByTheApplicationSetupAndEnableWithTheMfaTokenFinishTheSignIn(): void
    {
        $http = new MockHttp();
        $http->queue(200, ['status' => 'mfa_setup_required', 'mfa_token' => 'mfa_s1']);
        $http->queue(200, ['secret' => 'ABC', 'otpauth_url' => 'otpauth://totp/x']);
        $http->queue(200, array_merge(['recovery_codes' => [], 'user' => Fixtures::user()], Fixtures::pair(9)));
        $http->queue(204);
        $fox = new FoxLogin(['publishableKey' => 'pk_live_eu_x', 'httpClient' => $http->client]);

        $result = $fox->signIn(['email' => 'a@b.com', 'password' => 'pw']);
        self::assertSame(['status' => 'mfa_setup_required', 'mfaToken' => 'mfa_s1'], $result);
        self::assertSame('signed_out', $fox->state()['status']);

        self::assertSame(['secret' => 'ABC', 'otpauthUrl' => 'otpauth://totp/x'], $fox->setupTotp(['mfaToken' => 'mfa_s1']));
        self::assertSame('https://eu.auth.foxlogin.app/v1/client/mfa/totp/setup', (string) $http->lastRequest()->getUri());
        self::assertSame(['mfa_token' => 'mfa_s1'], $http->lastRequestBody());
        self::assertSame('', $http->lastRequest()->getHeaderLine('Authorization'));

        $done = $fox->enableTotp(['code' => '123456', 'mfaToken' => 'mfa_s1']);
        self::assertSame(['code' => '123456', 'mfa_token' => 'mfa_s1'], $http->lastRequestBody());
        self::assertSame([], $done['recoveryCodes']);
        self::assertSame('usr_eu_1', $done['user']->id);
        self::assertSame('at9', $fox->getToken());

        // Signed in: the same calls use the access token.
        $fox->disableTotp(['code' => '654321']);
        self::assertSame('/v1/client/mfa/totp/disable', $http->lastRequest()->getUri()->getPath());
        self::assertSame('Bearer at9', $http->lastRequest()->getHeaderLine('Authorization'));
        self::assertSame(['code' => '654321'], $http->lastRequestBody());
    }

    public function testSignedInUserTurnsTwoFactorOnWithTheAccessToken(): void
    {
        $http = new MockHttp();
        $http->queue(200, Fixtures::session(1));
        $http->queue(200, ['secret' => 'S', 'otpauth_url' => 'otpauth://totp/y']);
        $http->queue(200, ['recovery_codes' => ['r1', 'r2']]);
        $fox = new FoxLogin(['publishableKey' => 'pk_live_eu_x', 'httpClient' => $http->client]);

        try {
            $fox->setupTotp();
            self::fail('expected signed_out');
        } catch (FoxLoginError $e) {
            self::assertSame('signed_out', $e->getErrorCode());
        }

        $fox->signIn(['email' => 'a@b.com', 'password' => 'pw']);
        self::assertSame('otpauth://totp/y', $fox->setupTotp()['otpauthUrl']);
        self::assertSame('Bearer at1', $http->lastRequest()->getHeaderLine('Authorization'));
        $r = $fox->enableTotp(['code' => '111111']);
        self::assertSame(['recoveryCodes' => ['r1', 'r2'], 'user' => null], $r);
        self::assertSame(['code' => '111111'], $http->lastRequestBody());
    }

    public function testGoogleProfileRequiredCarriesTheFieldsAndCompleteGoogleSignUpSendsThem(): void
    {
        $http = new MockHttp();
        $http->queue(200, array_merge(['user' => array_merge(Fixtures::user(), ['profile' => ['username' => 'ada']])], Fixtures::pair(5)));
        $fox = new FoxLogin(['publishableKey' => 'pk_live_eu_x', 'httpClient' => $http->client]);

        self::assertNull($fox->handleRedirect(['page' => '1']));
        $r = $fox->handleRedirect([
            'fox_status' => 'profile_required', 'fox_ticket' => 'fxc_2',
            'fox_fields' => 'username,phone', 'fox_country' => 'DE', 'state' => 's1',
        ], 's1');
        self::assertSame(['status' => 'profile_required', 'ticket' => 'fxc_2', 'fields' => ['username', 'phone'], 'country' => 'DE'], $r);
        self::assertSame(
            ['status' => 'country_required', 'ticket' => 'fxc_3'],
            $fox->handleRedirect(['fox_status' => 'country_required', 'fox_ticket' => 'fxc_3', 'state' => 's1'], 's1')
        );
        self::assertNull($fox->handleRedirect(['fox_status' => 'profile_required', 'fox_ticket' => 't', 'fox_fields' => 'username', 'state' => 's1'], 's1')['country']);

        try {
            $fox->handleRedirect(['fox_error' => 'access_denied', 'state' => 'x'], 's1');
            self::fail('expected invalid_state');
        } catch (FoxLoginError $e) {
            self::assertSame('invalid_state', $e->getErrorCode());
        }
        try {
            $fox->handleRedirect(['fox_error' => 'access_denied']);
            self::fail('expected access_denied');
        } catch (FoxLoginError $e) {
            self::assertSame('access_denied', $e->getErrorCode());
            self::assertFalse($e->isRetryable());
        }

        try {
            $fox->completeGoogleSignUp(['ticket' => 'fxc_2', 'profile' => ['username' => 'ada', 'phone' => '0532']]);
            self::fail('expected invalid_field');
        } catch (FoxLoginError $e) {
            self::assertSame('invalid_field', $e->getErrorCode());
            self::assertSame('phone', $e->getDetails()['field']);
        }
        self::assertCount(0, $http->requests);

        $s = $fox->completeGoogleSignUp(['ticket' => 'fxc_2', 'profile' => ['username' => 'ada', 'phone' => '+905321112233']]);
        self::assertSame('ada', $s['user']->profile['username']);
        self::assertSame(['ticket' => 'fxc_2', 'profile' => ['username' => 'ada', 'phone' => '+905321112233']], $http->lastRequestBody());
    }

    public function testHandleRedirectExchangesTheCodeAtFoxRegion(): void
    {
        $http = new MockHttp();
        $http->queue(200, array_merge(['user' => array_merge(Fixtures::user(), ['region' => 'TR'])], Fixtures::pair(1)));
        $fox = new FoxLogin([
            'publishableKey' => 'pk_live_eu_x',
            'httpClient' => $http->client,
            'regionHosts' => ['TR' => 'http://localhost:8082'],
        ]);
        $r = $fox->handleRedirect(['fox_code' => 'fx1', 'fox_region' => 'tr', 'state' => 's1'], 's1');
        self::assertSame('signed_in', $r['status']);
        self::assertSame('http://localhost:8082/v1/client/oauth/token', (string) $http->lastRequest()->getUri());
        self::assertSame(['code' => 'fx1'], $http->lastRequestBody());
    }

    public function testCheckIpReadsTheIpCountryDecision(): void
    {
        $http = new MockHttp();
        $http->queue(200, ['country' => 'US', 'sign_up_allowed' => false, 'sign_in_allowed' => true, 'ip_check' => true]);
        $fox = new FoxLogin(['publishableKey' => 'pk_live_eu_x', 'httpClient' => $http->client]);

        self::assertSame(['country' => 'US', 'signUpAllowed' => false, 'signInAllowed' => true, 'ipCheck' => true], $fox->checkIp());
        self::assertSame('GET', $http->lastRequest()->getMethod());
        self::assertSame('https://eu.auth.foxlogin.app/v1/client/ip', (string) $http->lastRequest()->getUri());
        self::assertSame('pk_live_eu_x', $http->lastRequest()->getHeaderLine('X-Fox-Publishable-Key'));
    }

    public function testSmsSignInLocatesByPhoneSendsAndVerifies(): void
    {
        $http = new MockHttp();
        $locates = 0;
        $http->router = static function (RequestInterface $request) use (&$locates): Response {
            $body = json_decode((string) $request->getBody(), true) ?? [];
            switch ($request->getUri()->getPath()) {
                case '/v1/client/locate':
                    $locates++;
                    return new Response(200, [], json_encode(
                        ($body['phone'] ?? null) === '+905321234567' ? ['region' => 'TR', 'host' => 'https://tr.auth.foxlogin.app'] : [],
                        JSON_THROW_ON_ERROR
                    ));
                case '/v1/client/sign_in/sms':
                    return new Response(202, [], '{"status":"code_sent"}');
                case '/v1/client/sign_in/sms/verify':
                    return ($body['code'] ?? null) === '123456'
                        ? new Response(200, [], json_encode(array_merge(['user' => array_merge(Fixtures::user(), ['region' => 'TR'])], Fixtures::pair(3)), JSON_THROW_ON_ERROR))
                        : new Response(400, [], '{"error":{"code":"invalid_code","message":"x"}}');
                default:
                    return new Response(404, [], '{"error":{"code":"not_found","message":"x"}}');
            }
        };
        $fox = new FoxLogin(['publishableKey' => 'pk_live_eu_x', 'httpClient' => $http->client]);

        try {
            $fox->sendSmsCode(['phone' => '0532']);
            self::fail('expected invalid_field');
        } catch (FoxLoginError $e) {
            self::assertSame('invalid_field', $e->getErrorCode());
        }
        self::assertCount(0, $http->requests);

        self::assertSame(['status' => 'code_sent'], $fox->sendSmsCode(['phone' => '+90 532 123 45 67']));
        self::assertContains('tr.auth.foxlogin.app/v1/client/sign_in/sms', $http->hostPaths());
        self::assertSame(['phone' => '+905321234567'], $http->lastRequestBody());

        $r = $fox->signInWithSms(['phone' => '+905321234567', 'code' => '123456']);
        self::assertSame('signed_in', $r['status']);
        self::assertContains('tr.auth.foxlogin.app/v1/client/sign_in/sms/verify', $http->hostPaths());
        self::assertSame(1, $locates, 'the phone region is cached');
        self::assertSame('at3', $fox->getToken());
    }
}
