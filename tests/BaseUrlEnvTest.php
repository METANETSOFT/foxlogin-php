<?php

declare(strict_types=1);

namespace FoxLogin\Tests;

use Firebase\JWT\JWT;
use FoxLogin\Discovery;
use FoxLogin\FoxLogin;
use FoxLogin\FoxLoginAdmin;
use FoxLogin\TokenVerifier;
use PHPUnit\Framework\TestCase;

/**
 * `FOXLOGIN_BASE_URL` names the deployment root (where the discovery document is served).
 * Precedence: explicit `baseUrl` / `discoveryUrl` > the environment variable > built-in hosts.
 */
final class BaseUrlEnvTest extends TestCase
{
    private string|false $saved = false;

    protected function setUp(): void
    {
        Discovery::clearShared();
        TokenVerifier::clearCache();
        $this->saved = getenv(Discovery::BASE_URL_ENV);
    }

    protected function tearDown(): void
    {
        putenv($this->saved === false ? Discovery::BASE_URL_ENV : Discovery::BASE_URL_ENV . '=' . $this->saved);
        Discovery::clearShared();
        TokenVerifier::clearCache();
    }

    private static function env(?string $value): void
    {
        putenv($value === null ? Discovery::BASE_URL_ENV : Discovery::BASE_URL_ENV . '=' . $value);
    }

    /** A document served at `$root`, whose EU region lives on a host of its own. */
    private static function doc(string $root): array
    {
        $d = json_decode((string) file_get_contents(__DIR__ . '/fixtures/foxlogin-configuration.json'), true, 512, JSON_THROW_ON_ERROR);
        $d['issuer'] = $root;
        $d['management_api'] = $root;
        $jwks = 'https://eu-auth-env.foxlogin.app/.well-known/jwks.json';
        $d['regions'] = ['EU' => ['host' => 'https://eu-auth-env.foxlogin.app', 'jwks_uri' => $jwks, 'status' => 'active']];
        $d['jwks_uris'] = [$jwks];
        return $d;
    }

    private static function appConfig(): array
    {
        return [
            'id' => 'app_x', 'name' => 'A', 'region' => 'EU',
            'sign_in' => ['password' => true, 'email_code' => false],
            'providers' => ['google' => ['enabled' => false]],
            'user_fields' => ['fields' => [], 'custom' => []],
            'country_restriction' => ['mode' => 'all', 'countries' => []],
        ];
    }

    public function testEnvBaseUrlIsTrimmedAndEmptyIsUnset(): void
    {
        self::env('  https://api-env.foxlogin.app//  ');
        self::assertSame('https://api-env.foxlogin.app', Discovery::envBaseUrl());
        self::env('   ');
        self::assertNull(Discovery::envBaseUrl());
        self::env(null);
        self::assertNull(Discovery::envBaseUrl());
    }

    public function testClientReadsTheDiscoveryDocumentFromTheEnvironment(): void
    {
        self::env('https://api-env.foxlogin.app/');
        $f = new FakeFox(self::doc('https://api-env.foxlogin.app'), [
            'GET eu-auth-env.foxlogin.app/v1/client/app' => [200, self::appConfig()],
        ]);
        $fox = new FoxLogin(['publishableKey' => 'pk_live_eu_x', 'httpClient' => $f->client]);
        self::assertSame('app_x', $fox->getAppConfig()->id);
        self::assertSame(['api-env.foxlogin.app'], $f->docHosts());
        // Region hosts come from the document, not from the environment variable.
        self::assertSame(['eu-auth-env.foxlogin.app/v1/client/app'], $f->api());
    }

    public function testExplicitDiscoveryUrlWinsOverTheEnvironment(): void
    {
        self::env('https://api-env.foxlogin.app');
        $f = new FakeFox(self::doc('https://api-other.foxlogin.app'), [
            'GET eu-auth-env.foxlogin.app/v1/client/app' => [200, self::appConfig()],
        ]);
        $fox = new FoxLogin(['publishableKey' => 'pk_live_eu_x', 'httpClient' => $f->client, 'discoveryUrl' => 'https://api-other.foxlogin.app']);
        $fox->getAppConfig();
        self::assertSame(['api-other.foxlogin.app'], $f->docHosts());
    }

    public function testExplicitBaseUrlWinsOverTheEnvironment(): void
    {
        self::env('https://api-env.foxlogin.app');
        $f = new FakeFox(self::doc('https://eu.auth.foxlogin.app'), [
            'GET eu.auth.foxlogin.app/v1/client/app' => [200, self::appConfig()],
        ]);
        $fox = new FoxLogin(['publishableKey' => 'pk_live_eu_x', 'httpClient' => $f->client, 'baseUrl' => 'https://eu.auth.foxlogin.app']);
        $fox->getAppConfig();
        self::assertSame(['eu.auth.foxlogin.app'], $f->docHosts());
        self::assertSame(['eu.auth.foxlogin.app/v1/client/app'], $f->api());
    }

    public function testAdminUsesTheEnvironmentAsBase(): void
    {
        self::env('https://api-env2.foxlogin.app');
        $f = new FakeFox(self::doc('https://api-env2.foxlogin.app'), [
            'GET api-env2.foxlogin.app/v1/applications' => [200, ['data' => []]],
        ]);
        $admin = new FoxLoginAdmin(['secretKey' => 'sk_live_eu_x', 'httpClient' => $f->client]);
        self::assertSame([], $admin->listApplications());
        self::assertSame(['api-env2.foxlogin.app'], $f->docHosts());
        self::assertSame(['api-env2.foxlogin.app/v1/applications'], $f->api());
    }

    public function testAdminExplicitBaseUrlWinsOverTheEnvironment(): void
    {
        self::env('https://api-env2.foxlogin.app');
        $f = new FakeFox(self::doc('https://api-mine.foxlogin.app'), [
            'GET api-mine.foxlogin.app/v1/applications' => [200, ['data' => []]],
        ]);
        $admin = new FoxLoginAdmin(['secretKey' => 'sk_live_eu_x', 'httpClient' => $f->client, 'baseUrl' => 'https://api-mine.foxlogin.app']);
        $admin->listApplications();
        self::assertSame(['api-mine.foxlogin.app'], $f->docHosts());
        self::assertSame(['api-mine.foxlogin.app/v1/applications'], $f->api());
    }

    public function testEmptyEnvironmentIsIgnored(): void
    {
        self::env('  ');
        $f = new FakeFox(self::doc('https://api.foxlogin.app'), [
            'GET eu-auth-env.foxlogin.app/v1/client/app' => [200, self::appConfig()],
            'GET api.foxlogin.app/v1/applications' => [200, ['data' => []]],
        ]);
        $fox = new FoxLogin(['publishableKey' => 'pk_live_eu_x', 'httpClient' => $f->client]);
        $fox->getAppConfig();
        $admin = new FoxLoginAdmin(['secretKey' => 'sk_live_eu_x', 'httpClient' => $f->client]);
        $admin->listApplications();
        self::assertSame(['eu.auth.foxlogin.app', 'api.foxlogin.app'], $f->docHosts());
    }

    public function testVerifyTokenReadsTheDocumentFromTheEnvironment(): void
    {
        self::env('https://api-env.foxlogin.app');
        $pair = sodium_crypto_sign_keypair();
        $jwk = ['kty' => 'OKP', 'crv' => 'Ed25519', 'kid' => 'env-v1', 'alg' => 'EdDSA', 'use' => 'sig', 'x' => rtrim(strtr(base64_encode(sodium_crypto_sign_publickey($pair)), '+/', '-_'), '=')];
        $f = new FakeFox(self::doc('https://api-env.foxlogin.app'), [
            'GET eu-auth-env.foxlogin.app/.well-known/jwks.json' => [200, ['keys' => [$jwk]]],
        ]);
        $now = time();
        $token = JWT::encode(
            ['iss' => 'https://api-env.foxlogin.app', 'sub' => 'usr_eu_1', 'rgn' => 'EU', 'app' => 'app_1', 'iat' => $now, 'exp' => $now + 600],
            base64_encode(sodium_crypto_sign_secretkey($pair)),
            'EdDSA',
            'env-v1'
        );
        self::assertSame('usr_eu_1', TokenVerifier::verifyToken($token, ['httpClient' => $f->client, 'multiApp' => true])->sub);
        self::assertSame(['api-env.foxlogin.app'], $f->docHosts());
    }
}
