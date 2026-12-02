<?php

declare(strict_types=1);

namespace FoxLogin\Tests;

use FoxLogin\FoxLogin;
use FoxLogin\FoxLoginError;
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
}
