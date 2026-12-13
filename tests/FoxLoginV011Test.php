<?php

declare(strict_types=1);

namespace FoxLogin\Tests;

use FoxLogin\FoxLogin;
use FoxLogin\FoxLoginError;
use GuzzleHttp\Psr7\Response;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\RequestInterface;

/**
 * SDK contract 0.11 client calls: sign-in with an identifier (email or username), locate by
 * username, and `sign_in.username` in the app info. Fake two-region server: EU and TR.
 */
final class FoxLoginV011Test extends TestCase
{
    private const TR = 'https://tr.auth.foxlogin.app';

    private MockHttp $http;
    /** @var array<string, array{0: int, 1: array<string, mixed>|null}> "METHOD host/path" -> answer */
    private array $routes = [];
    /** @var array<string, mixed> */
    private array $appConfig = [];

    protected function setUp(): void
    {
        $this->http = new MockHttp();
        $this->appConfig = ['sign_in' => ['password' => true, 'email_code' => false, 'username' => true]];
        $this->http->router = function (RequestInterface $request): Response {
            $uri = $request->getUri();
            if ($uri->getPath() === '/v1/client/app') {
                return self::json(200, $this->appConfig);
            }
            $key = $request->getMethod() . ' ' . $uri->getHost() . $uri->getPath();
            if (isset($this->routes[$key])) {
                return self::json($this->routes[$key][0], $this->routes[$key][1]);
            }
            return self::json(404, ['error' => ['code' => 'not_found', 'message' => "no route {$key}"]]);
        };
    }

    /** @param array<string, mixed>|null $body */
    private static function json(int $status, ?array $body): Response
    {
        return new Response($status, [], $body !== null ? json_encode($body, JSON_THROW_ON_ERROR) : null);
    }

    /** @param array<string, mixed>|null $answer */
    private function route(string $method, string $hostPath, int $status, ?array $answer): void
    {
        $this->routes["{$method} {$hostPath}"] = [$status, $answer];
    }

    private function fox(): FoxLogin
    {
        return new FoxLogin(['publishableKey' => 'pk_live_eu_x', 'httpClient' => $this->http->client]);
    }

    /** @return array<string, mixed> */
    private static function trSession(): array
    {
        return array_merge(
            ['user' => array_merge(Fixtures::user(), ['id' => 'usr_tr_1', 'region' => 'TR', 'country' => 'TR'])],
            Fixtures::pair(1)
        );
    }

    /** @return array<int, array<string, mixed>> host/path => body of each request, in order */
    private function sent(): array
    {
        return array_map(static function (array $entry): array {
            $uri = $entry['request']->getUri();
            $body = json_decode((string) $entry['request']->getBody(), true);
            return [$uri->getHost() . $uri->getPath() => is_array($body) ? $body : null];
        }, $this->http->requests);
    }

    public function testSignInWithAUsernameLocatesItAndSendsTheIdentifier(): void
    {
        $this->route('POST', 'eu.auth.foxlogin.app/v1/client/locate', 200, ['region' => 'TR', 'host' => self::TR]);
        $this->route('POST', 'tr.auth.foxlogin.app/v1/client/sign_in', 200, self::trSession());

        $fox = $this->fox();
        $result = $fox->signIn(['identifier' => 'ayse', 'password' => 'pw']);

        self::assertSame('signed_in', $result['status']);
        self::assertSame('usr_tr_1', $result['user']->id);
        $sent = $this->sent();
        self::assertSame(['eu.auth.foxlogin.app/v1/client/app' => null], $sent[0]);
        self::assertSame(['eu.auth.foxlogin.app/v1/client/locate' => ['username' => 'ayse']], $sent[1]);
        self::assertSame(['tr.auth.foxlogin.app/v1/client/sign_in' => ['identifier' => 'ayse', 'password' => 'pw']], $sent[2]);
    }

    public function testSignInWithAnEmailIdentifierLocatesTheEmail(): void
    {
        $this->route('POST', 'eu.auth.foxlogin.app/v1/client/locate', 200, ['region' => 'TR', 'host' => self::TR]);
        $this->route('POST', 'tr.auth.foxlogin.app/v1/client/sign_in', 200, self::trSession());

        $this->fox()->signIn(['identifier' => 'ayse@anka.com.tr', 'password' => 'pw']);

        self::assertSame([
            ['eu.auth.foxlogin.app/v1/client/locate' => ['email' => 'ayse@anka.com.tr']],
            ['tr.auth.foxlogin.app/v1/client/sign_in' => ['identifier' => 'ayse@anka.com.tr', 'password' => 'pw']],
        ], array_slice($this->sent(), 0, 2));
    }

    public function testSignInWithEmailKeepsWorking(): void
    {
        $this->route('POST', 'eu.auth.foxlogin.app/v1/client/locate', 200, ['region' => 'TR', 'host' => self::TR]);
        $this->route('POST', 'tr.auth.foxlogin.app/v1/client/sign_in', 200, self::trSession());

        $this->fox()->signIn(['email' => 'ayse@anka.com.tr', 'password' => 'pw']);

        self::assertSame(
            ['tr.auth.foxlogin.app/v1/client/sign_in' => ['email' => 'ayse@anka.com.tr', 'password' => 'pw']],
            $this->sent()[1]
        );
    }

    public function testUsernameSignInOffSkipsLocateAndAWrongUsernameIsInvalidCredentials(): void
    {
        $this->appConfig['sign_in']['username'] = false;
        $this->route('POST', 'eu.auth.foxlogin.app/v1/client/sign_in', 401, ['error' => [
            'code' => 'invalid_credentials', 'message' => 'Wrong email or password.',
        ]]);

        try {
            $this->fox()->signIn(['identifier' => 'nobody', 'password' => 'pw']);
            self::fail('Expected invalid_credentials.');
        } catch (FoxLoginError $e) {
            self::assertSame('invalid_credentials', $e->getErrorCode());
            self::assertSame(401, $e->getStatus());
        }
        self::assertSame([
            ['eu.auth.foxlogin.app/v1/client/app' => null],
            ['eu.auth.foxlogin.app/v1/client/sign_in' => ['identifier' => 'nobody', 'password' => 'pw']],
        ], $this->sent());
    }

    public function testLocateByUsername(): void
    {
        $this->route('POST', 'eu.auth.foxlogin.app/v1/client/locate', 200, ['region' => 'tr', 'host' => self::TR . '/']);

        self::assertSame(['region' => 'TR', 'host' => self::TR], $this->fox()->locate(['username' => 'ayse']));
        self::assertSame([['eu.auth.foxlogin.app/v1/client/locate' => ['username' => 'ayse']]], $this->sent());
    }

    public function testAppInfoExposesUsernameSignIn(): void
    {
        $config = $this->fox()->getAppConfig();
        self::assertTrue($config->usernameSignIn());
        self::assertTrue($config->signIn['username']);

        $this->appConfig = ['sign_in' => ['password' => true, 'email_code' => false]];
        self::assertFalse($this->fox()->getAppConfig()->usernameSignIn());
    }
}
