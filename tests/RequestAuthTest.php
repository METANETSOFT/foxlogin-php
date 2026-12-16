<?php

declare(strict_types=1);

namespace FoxLogin\Tests;

use FoxLogin\FoxLoginError;
use FoxLogin\Server\RequestAuth;
use FoxLogin\SessionClaims;
use PHPUnit\Framework\TestCase;

final class RequestAuthTest extends TestCase
{
    public function testBearerToken(): void
    {
        self::assertSame('abc.def.ghi', RequestAuth::bearerToken('Bearer abc.def.ghi'));
        self::assertSame('abc.def.ghi', RequestAuth::bearerToken("bearer \tabc.def.ghi "));
        self::assertNull(RequestAuth::bearerToken('Basic abc'));
        self::assertNull(RequestAuth::bearerToken('Bearer a b'));
        self::assertNull(RequestAuth::bearerToken(null));
    }

    public function testTokenFromHeaderThenCookie(): void
    {
        self::assertSame('h', RequestAuth::token('Bearer h', 'foxlogin_token=c'));
        self::assertSame('c', RequestAuth::token(null, 'a=1; foxlogin_token="c"; b=2'));
        self::assertSame('x', RequestAuth::token(null, 'mine=x', ['cookieName' => 'mine']));
        self::assertNull(RequestAuth::token(null, 'foxlogin_token=c', ['cookieName' => false]));
        self::assertNull(RequestAuth::token(null, 'foxlogin_token=', []));
    }

    public function testAuthenticate(): void
    {
        $t = new TestTokens();
        self::assertSame('usr_eu_1', RequestAuth::authenticate($t->sign(), $t->options())->sub);
        self::assertSame('usr_eu_1', RequestAuth::authenticate($t->sign(), $t->options() + ['cookieName' => 'x'])->sub);

        $this->assertError(401, 'signed_out', fn () => RequestAuth::authenticate(null, $t->options()));
        $this->assertError(401, 'invalid_token', fn () => RequestAuth::authenticate('bad', $t->options()));
        $this->assertError(401, 'wrong_application', fn () => RequestAuth::authenticate($t->sign(['app' => 'app_x', 'aud' => 'app_x']), $t->options()));
        $this->assertError(403, 'requirements_pending', fn () => RequestAuth::authenticate($t->sign(['req' => ['data_required']]), $t->options()));
    }

    public function testLabels(): void
    {
        $claims = SessionClaims::fromArray(['sub' => 'u', 'labels' => ['role' => ['staff', 'admin'], 'plan' => 'pro']]);
        self::assertTrue(RequestAuth::hasLabel($claims, 'role', ['admin']));
        self::assertTrue(RequestAuth::hasLabel($claims, 'plan', ['free', 'pro']));
        self::assertTrue(RequestAuth::hasLabel($claims, 'plan'));
        self::assertFalse(RequestAuth::hasLabel($claims, 'role', ['owner']));
        self::assertFalse(RequestAuth::hasLabel($claims, 'beta'));
        self::assertFalse(RequestAuth::hasLabel(null, 'role'));

        RequestAuth::requireLabel($claims, 'role', ['admin']);
        $this->assertError(403, 'forbidden', fn () => RequestAuth::requireLabel($claims, 'role', ['owner']));
        $this->assertError(401, 'signed_out', fn () => RequestAuth::requireLabel(null, 'role'));
    }

    public function testErrorBody(): void
    {
        $e = new FoxLoginError(403, 'step_up_required', 'Confirm it is you.', false, null, null, ['factor' => 'mfa']);
        self::assertSame(['error' => ['code' => 'step_up_required', 'message' => 'Confirm it is you.', 'details' => ['factor' => 'mfa']]], RequestAuth::errorBody($e));
        self::assertSame(['error' => ['code' => 'forbidden', 'message' => 'You do not have access to this.']], RequestAuth::errorBody(RequestAuth::forbidden()));
        self::assertSame(401, RequestAuth::status(new FoxLoginError(0, 'invalid_option', 'x')));
    }

    private function assertError(int $status, string $code, callable $fn): void
    {
        try {
            $fn();
            self::fail("Expected {$code}.");
        } catch (FoxLoginError $e) {
            self::assertSame($code, $e->getErrorCode());
            self::assertSame($status, $e->getStatus());
        }
    }
}
