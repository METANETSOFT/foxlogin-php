<?php

declare(strict_types=1);

namespace FoxLogin\Tests;

use FoxLogin\FoxLoginAdmin;
use FoxLogin\FoxLoginError;
use PHPUnit\Framework\TestCase;

/** SDK contract 0.11 management calls: tokens verify, token_alg, sign_in.username, claim link. */
final class FoxLoginAdminV011Test extends TestCase
{
    private MockHttp $http;

    protected function setUp(): void
    {
        $this->http = new MockHttp();
    }

    private function admin(string $key = 'sk_live_eu_x'): FoxLoginAdmin
    {
        return new FoxLoginAdmin(['apiKey' => $key, 'httpClient' => $this->http->client, 'baseUrl' => 'https://api.test']);
    }

    private function sent(): string
    {
        $request = $this->http->lastRequest();
        self::assertNotNull($request);
        return $request->getMethod() . ' ' . $request->getUri()->getHost() . $request->getUri()->getPath();
    }

    /** @return array<string, mixed> */
    private static function app(array $extra = []): array
    {
        return $extra + ['id' => 'app_1', 'name' => 'Anka', 'region' => 'EU', 'publishable_key' => 'pk_live_eu_a', 'created_at' => '2026-12-13T00:00:00Z'];
    }

    public function testVerifyTokenAsksFoxLoginFromTheServer(): void
    {
        $this->http->queue(200, ['valid' => true, 'alg' => 'ML-DSA-44', 'claims' => [
            'iss' => 'https://api.foxlogin.app', 'sub' => 'usr_eu_1', 'rgn' => 'EU', 'app' => 'app_1',
            'sid' => 'ses_1', 'labels' => ['role' => ['owner']], 'iat' => 1, 'exp' => 2, 'amr' => ['pwd'],
        ]]);
        $result = $this->admin()->verifyToken('app_1', 'eyJ.x.y');

        self::assertSame('POST api.test/v1/applications/app_1/tokens/verify', $this->sent());
        self::assertSame(['token' => 'eyJ.x.y'], $this->http->lastRequestBody());
        $request = $this->http->lastRequest();
        self::assertSame('Bearer sk_live_eu_x', $request->getHeaderLine('Authorization'));
        // A server call: nothing that marks a browser request.
        self::assertFalse($request->hasHeader('Origin'));
        self::assertFalse($request->hasHeader('Sec-Fetch-Site'));
        self::assertTrue($result['valid']);
        self::assertSame('ML-DSA-44', $result['alg']);
        self::assertSame('usr_eu_1', $result['claims']->sub);
        self::assertSame(['role' => ['owner']], $result['claims']->labels);
        self::assertSame(['pwd'], $result['claims']->amr);
    }

    public function testVerifyTokenErrorsPassThrough(): void
    {
        $this->http->queue(401, ['error' => ['code' => 'invalid_token', 'message' => 'The token is not valid.']]);
        try {
            $this->admin()->verifyToken('app_1', 'bad');
            self::fail('Expected invalid_token.');
        } catch (FoxLoginError $e) {
            self::assertSame(401, $e->getStatus());
            self::assertSame('invalid_token', $e->getErrorCode());
        }

        $this->http->queue(403, ['error' => ['code' => 'secret_key_in_browser', 'message' => 'Verify tokens from your server.']]);
        try {
            $this->admin()->verifyToken('app_1', 'tok');
            self::fail('Expected secret_key_in_browser.');
        } catch (FoxLoginError $e) {
            self::assertSame('secret_key_in_browser', $e->getErrorCode());
        }
    }

    public function testCreateApplicationSendsTokenAlgOnlyWhenGiven(): void
    {
        $this->http->queue(201, self::app(['token_alg' => 'ML-DSA-44']));
        $app = $this->admin('fk_live_x')->createApplication(['name' => 'Anka', 'region' => 'EU', 'tokenAlg' => 'ML-DSA-44']);
        self::assertSame('POST api.test/v1/applications', $this->sent());
        self::assertSame('ML-DSA-44', $this->http->lastRequestBody()['token_alg']);
        self::assertSame('ML-DSA-44', $app->tokenAlg);

        $this->http->queue(201, self::app(['token_alg' => 'EdDSA']));
        $this->admin('fk_live_x')->createApplication(['name' => 'Anka', 'region' => 'EU', 'token_alg' => 'EdDSA']);
        self::assertSame('EdDSA', $this->http->lastRequestBody()['token_alg']);

        $this->http->queue(201, self::app());
        $this->admin('fk_live_x')->createApplication(['name' => 'Anka', 'region' => 'EU']);
        self::assertArrayNotHasKey('token_alg', $this->http->lastRequestBody());
    }

    public function testUpdateApplicationTurnsOnUsernameSignIn(): void
    {
        $this->http->queue(200, self::app());
        $app = $this->admin()->updateApplication('app_1', ['sign_in' => ['username' => true]]);
        self::assertSame('PATCH api.test/v1/applications/app_1', $this->sent());
        self::assertSame(['sign_in' => ['username' => true]], $this->http->lastRequestBody());
        self::assertSame('app_1', $app->id);

        $this->http->queue(200, self::app());
        $this->admin()->updateApplication('app_1', ['signIn' => ['username' => false]]);
        self::assertSame(['sign_in' => ['username' => false]], $this->http->lastRequestBody());

        $this->http->queue(400, ['error' => ['code' => 'username_field_off', 'message' => 'Turn the username field on first.']]);
        try {
            $this->admin()->updateApplication('app_1', ['sign_in' => ['username' => true]]);
            self::fail('Expected username_field_off.');
        } catch (FoxLoginError $e) {
            self::assertSame(400, $e->getStatus());
            self::assertSame('username_field_off', $e->getErrorCode());
        }
    }

    public function testUpdateApplicationSendsSecuritySettings(): void
    {
        $this->http->queue(200, self::app());
        $this->admin()->updateApplication('app_1', [
            'password' => ['min_length' => 12, 'require_symbol' => true, 'leaked_check' => true],
            'lockout' => ['enabled' => true, 'max_attempts' => 5, 'window_minutes' => 15, 'lock_minutes' => 30],
            'session' => ['lifetime_minutes' => 1440, 'idle_timeout_minutes' => null],
            'blockDisposableEmail' => true,
            'allowedOrigins' => [],
            'mfa' => ['policy' => 'required'],
        ]);
        self::assertSame('PATCH api.test/v1/applications/app_1', $this->sent());
        self::assertSame([
            'password' => ['min_length' => 12, 'require_symbol' => true, 'leaked_check' => true],
            'lockout' => ['enabled' => true, 'max_attempts' => 5, 'window_minutes' => 15, 'lock_minutes' => 30],
            'session' => ['lifetime_minutes' => 1440, 'idle_timeout_minutes' => null],
            'mfa' => ['policy' => 'required'],
            'block_disposable_email' => true,
            'allowed_origins' => [],
        ], $this->http->lastRequestBody());
    }

    public function testCreateClaimLink(): void
    {
        $this->http->queue(200, ['claim_url' => 'https://dashboard.foxlogin.app/claim/clm_1']);
        self::assertSame('https://dashboard.foxlogin.app/claim/clm_1', $this->admin('fk_live_x')->createClaimLink());
        self::assertSame('POST api.test/v1/claim-link', $this->sent());
        self::assertSame('Bearer fk_live_x', $this->http->lastRequest()->getHeaderLine('Authorization'));

        foreach ([[409, 'already_claimed'], [404, 'not_agent_account']] as [$status, $code]) {
            $this->http->queue($status, ['error' => ['code' => $code, 'message' => 'x']]);
            try {
                $this->admin('fk_live_x')->createClaimLink();
                self::fail("Expected {$code}.");
            } catch (FoxLoginError $e) {
                self::assertSame($status, $e->getStatus());
                self::assertSame($code, $e->getErrorCode());
            }
        }
    }
}
