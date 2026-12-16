<?php

declare(strict_types=1);

namespace FoxLogin\Tests\Symfony;

use FoxLogin\SessionClaims;
use FoxLogin\Symfony\FoxLoginUser;
use FoxLogin\Tests\TestTokens;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;

final class SymfonyIntegrationTest extends TestCase
{
    private static TestTokens $tokens;
    private static TestKernel $kernel;

    public static function setUpBeforeClass(): void
    {
        self::$tokens = new TestTokens();
        self::$kernel = new TestKernel(self::$tokens->jwks());
        self::$kernel->boot();
    }

    public static function tearDownAfterClass(): void
    {
        self::$kernel->shutdown();
    }

    /** @param array<string, string> $headers */
    private function get(string $path, array $headers = [], array $cookies = []): Response
    {
        $server = [];
        foreach ($headers as $k => $v) {
            $server['HTTP_' . strtoupper(str_replace('-', '_', $k))] = $v;
        }
        $request = Request::create($path, 'GET', [], $cookies, [], $server);
        $response = self::$kernel->handle($request);
        self::$kernel->terminate($request, $response);
        return $response;
    }

    private function bearer(array $claims = []): array
    {
        return ['Authorization' => 'Bearer ' . self::$tokens->sign($claims)];
    }

    /** @return array<string, mixed> */
    private static function json(Response $r): array
    {
        return json_decode((string) $r->getContent(), true, 512, JSON_THROW_ON_ERROR);
    }

    private function assertError(Response $r, int $status, string $code): void
    {
        self::assertSame($status, $r->getStatusCode(), (string) $r->getContent());
        self::assertSame($code, self::json($r)['error']['code']);
        self::assertNotSame('', self::json($r)['error']['message']);
    }

    public function testValidTokenSignsInTheUser(): void
    {
        $r = $this->get('/api/me', $this->bearer());
        self::assertSame(200, $r->getStatusCode(), (string) $r->getContent());
        self::assertSame(['id' => 'usr_eu_1', 'roles' => ['ROLE_USER']], self::json($r));

        $r = $this->get('/api/me', [], ['foxlogin_token' => self::$tokens->sign()]);
        self::assertSame(200, $r->getStatusCode(), (string) $r->getContent());
    }

    public function testMissingOrBadTokenIs401(): void
    {
        $this->assertError($this->get('/api/me'), 401, 'signed_out');
        $this->assertError($this->get('/api/me', ['Authorization' => 'Bearer bad.token.here']), 401, 'invalid_token');
        $this->assertError($this->get('/api/me', $this->bearer(['app' => 'app_x', 'aud' => 'app_x'])), 401, 'wrong_application');
        $this->assertError($this->get('/api/me', $this->bearer(['req' => ['data_required']])), 403, 'requirements_pending');
    }

    public function testRolesFromTheRoleLabel(): void
    {
        $r = $this->get('/api/admin', $this->bearer(['labels' => ['role' => ['staff', 'admin']]]));
        self::assertSame(200, $r->getStatusCode(), (string) $r->getContent());
        self::assertSame(['ROLE_USER', 'ROLE_STAFF', 'ROLE_ADMIN'], self::json($r)['roles']);

        $this->assertError($this->get('/api/admin', $this->bearer(['labels' => ['role' => 'viewer']])), 403, 'forbidden');
        $this->assertError($this->get('/api/admin'), 401, 'signed_out');
    }

    public function testPublicRouteWithoutToken(): void
    {
        $r = $this->get('/api/public');
        self::assertSame(200, $r->getStatusCode(), (string) $r->getContent());
        self::assertSame(['id' => null, 'roles' => []], self::json($r));
    }

    public function testRolesOf(): void
    {
        $claims = SessionClaims::fromArray(['sub' => 'u', 'labels' => ['role' => 'super-admin', 'tier' => 'x']]);
        self::assertSame(['ROLE_USER', 'ROLE_SUPER_ADMIN'], FoxLoginUser::rolesOf($claims, 'role'));
        self::assertSame(['ROLE_USER'], FoxLoginUser::rolesOf($claims, null));
    }
}
