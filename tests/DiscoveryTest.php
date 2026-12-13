<?php

declare(strict_types=1);

namespace FoxLogin\Tests;

use Firebase\JWT\JWT;
use FoxLogin\Discovery;
use FoxLogin\FoxLogin;
use FoxLogin\FoxLoginAdmin;
use FoxLogin\FoxLoginError;
use FoxLogin\HostPolicy;
use FoxLogin\MemoryStorage;
use FoxLogin\TokenVerifier;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\RequestInterface;

/**
 * SDK contract 0.11: hosts and paths come from the discovery document
 * (`GET /.well-known/foxlogin-configuration`, docs/discovery.md).
 */
final class DiscoveryTest extends TestCase
{
    protected function setUp(): void
    {
        Discovery::clearShared();
        TokenVerifier::clearCache();
    }

    /** A document as the server builds it today, from api/openapi.yaml. */
    private static function today(): array
    {
        return json_decode((string) file_get_contents(__DIR__ . '/fixtures/foxlogin-configuration.json'), true, 512, JSON_THROW_ON_ERROR);
    }

    /** Today's document plus a region `US` that no SDK release knows, on a host of its own. */
    private static function withUsRegion(): array
    {
        $d = self::today();
        $jwks = 'https://us-east.auth.foxlogin.app/.well-known/jwks.json';
        $d['regions']['US'] = ['host' => 'https://us-east.auth.foxlogin.app', 'jwks_uri' => $jwks, 'status' => 'active'];
        $d['jwks_uris'][] = $jwks;
        return $d;
    }

    private static function appConfig(): array
    {
        return [
            'id' => 'app_1', 'name' => 'A', 'region' => 'US',
            'sign_in' => ['password' => true, 'email_code' => false],
            'providers' => ['google' => ['enabled' => false]],
            'user_fields' => ['fields' => [], 'custom' => []],
            'country_restriction' => ['mode' => 'all', 'countries' => []],
        ];
    }

    private static function user(string $region): array
    {
        return [
            'id' => 'usr_' . strtolower($region) . '_1', 'region' => $region, 'email' => 'sam@example.com', 'email_verified' => true,
            'name' => 'Sam', 'country' => 'US', 'status' => 'active', 'labels' => [], 'created_at' => '2026-12-11T00:00:00Z', 'last_sign_in_at' => null,
        ];
    }

    private static function session(?array $user, int $n = 1): array
    {
        return ['user' => $user, 'session_id' => 'ses_1', 'access_token' => "at{$n}", 'refresh_token' => "rt{$n}", 'token_type' => 'Bearer', 'expires_in' => 600];
    }

    /** Sets the discovery clock of a client; returns `later(seconds after now)`. */
    private static function clock(Discovery|FoxLogin|FoxLoginAdmin $x): \Closure
    {
        $d = $x instanceof Discovery ? $x : (new \ReflectionProperty($x, 'discovery'))->getValue($x);
        $t0 = time();
        $now = $t0;
        $d->setClock(static function () use (&$now): int {
            return $now;
        });
        return static function (int $seconds) use (&$now, $t0): void {
            $now = $t0 + $seconds;
        };
    }

    private static function code(\Closure $f): string
    {
        try {
            $f();
        } catch (FoxLoginError $e) {
            return $e->getErrorCode();
        }
        return 'no error';
    }

    public function testANewRegionInTheDocumentIsUsedForTheAccountsCalls(): void
    {
        $f = new FakeFox(self::withUsRegion(), [
            'POST eu.auth.foxlogin.app/v1/client/locate' => [200, ['region' => 'US', 'host' => 'https://us-east.auth.foxlogin.app']],
            'POST us-east.auth.foxlogin.app/v1/client/sign_in' => [200, self::session(self::user('US'))],
            'GET us-east.auth.foxlogin.app/v1/client/profile' => [200, self::user('US')],
            'POST us-east.auth.foxlogin.app/v1/client/token' => [200, self::session(null, 2)],
        ]);
        $fox = new FoxLogin(['publishableKey' => 'pk_live_eu_x', 'httpClient' => $f->client]);
        $fox->signIn(['email' => 'sam@example.com', 'password' => 'pw']);
        self::assertSame('https://us-east.auth.foxlogin.app', $fox->accountHost());
        $fox->getProfile();
        self::assertSame('at2', $fox->refresh());
        self::assertSame([
            'eu.auth.foxlogin.app/v1/client/locate',
            'us-east.auth.foxlogin.app/v1/client/sign_in',
            'us-east.auth.foxlogin.app/v1/client/profile',
            'us-east.auth.foxlogin.app/v1/client/token',
        ], $f->api());
        // Read once, from the publishable key's region; every later call used the copy.
        self::assertSame(['eu.auth.foxlogin.app'], $f->docHosts());
    }

    public function testAPublishableKeyOfARegionThePackageDoesNotKnow(): void
    {
        $f = new FakeFox(self::withUsRegion(), ['GET us-east.auth.foxlogin.app/v1/client/app' => [200, self::appConfig()]]);
        $fox = new FoxLogin(['publishableKey' => 'pk_live_us_x', 'httpClient' => $f->client, 'discoveryUrl' => 'https://api.foxlogin.app']);
        self::assertSame('app_1', $fox->getAppConfig()->id);
        self::assertSame(['api.foxlogin.app'], $f->docHosts());
    }

    public function testAPathMovedInTheDocumentIsUsedByTypedMethodsAndUrlBuilders(): void
    {
        $d = self::today();
        $d['operations']['client.sign_in'] = ['method' => 'POST', 'path' => '/v2/client/sign_in', 'server' => 'region'];
        $d['operations']['hosted.sign_in'] = ['method' => 'GET', 'path' => '/pages/sign-in', 'server' => 'hosted'];
        $d['regions']['EU']['host'] = 'https://eu2.auth.foxlogin.app';
        $f = new FakeFox($d, [
            'POST /v1/client/locate' => [200, ['region' => 'EU', 'host' => 'https://eu2.auth.foxlogin.app']],
            'POST eu2.auth.foxlogin.app/v2/client/sign_in' => [200, self::session(self::user('EU'))],
        ]);
        $fox = new FoxLogin(['publishableKey' => 'pk_live_eu_x', 'httpClient' => $f->client]);
        $fox->signIn(['email' => 'a@example.com', 'password' => 'pw']);
        self::assertSame('usr_eu_1', $fox->user()?->id);
        $url = parse_url($fox->hostedSignInUrl(['redirectUri' => 'https://app.example/cb', 'state' => 's', 'codeChallenge' => 'c']));
        self::assertSame('eu2.auth.foxlogin.app/pages/sign-in', $url['host'] . $url['path']);
    }

    public function testRequestReachesOperationsThisPackageHasNoMethodFor(): void
    {
        $d = self::today();
        $d['operations']['client.widgets.get'] = ['method' => 'GET', 'path' => '/v1/client/widgets/{widget_id}', 'server' => 'region'];
        $d['operations']['users.notes.add'] = ['method' => 'POST', 'path' => '/v1/applications/{app_id}/users/{user_id}/notes', 'server' => 'management'];
        $f = new FakeFox($d, [
            'POST /v1/client/locate' => [200, ['region' => 'EU', 'host' => 'https://eu.auth.foxlogin.app']],
            'POST /v1/client/sign_in' => [200, self::session(self::user('EU'))],
            'GET eu.auth.foxlogin.app/v1/client/widgets/w%201' => static fn (RequestInterface $r): array => [200, ['id' => 'w 1', 'auth' => $r->getHeaderLine('Authorization'), 'q' => $r->getUri()->getQuery()]],
            'POST api.foxlogin.app/v1/applications/app_1/users/usr_eu_1/notes' => static fn (RequestInterface $r): array => [201, ['text' => json_decode((string) $r->getBody(), true)['text'], 'auth' => $r->getHeaderLine('Authorization')]],
        ]);
        $fox = new FoxLogin(['publishableKey' => 'pk_live_eu_x', 'httpClient' => $f->client]);
        $fox->signIn(['email' => 'a@example.com', 'password' => 'pw']);
        self::assertSame(['id' => 'w 1', 'auth' => 'Bearer at1', 'q' => 'expand=all'], $fox->request('client.widgets.get', ['params' => ['widget_id' => 'w 1'], 'query' => ['expand' => 'all']]));

        $admin = new FoxLoginAdmin(['secretKey' => 'sk_live_eu_x', 'httpClient' => $f->client]);
        self::assertSame(['text' => 'hi', 'auth' => 'Bearer sk_live_eu_x'], $admin->request('users.notes.add', ['params' => ['app_id' => 'app_1', 'user_id' => 'usr_eu_1'], 'body' => ['text' => 'hi']]));
        // The document is public: the secret key is never sent to read it.
        foreach ($f->docs() as $r) {
            self::assertSame('', $r->getHeaderLine('Authorization'));
        }
        self::assertSame('wrong_server', self::code(fn () => $fox->request('users.notes.add', ['params' => ['app_id' => 'a', 'user_id' => 'u']])));
        self::assertSame('missing_parameter', self::code(fn () => $admin->request('users.notes.add', ['params' => ['app_id' => 'a']])));
        self::assertSame('unknown_operation', self::code(fn () => $admin->request('nothing.here')));
        self::assertSame('https://eu.auth.foxlogin.app/v1/oauth/github/start', $fox->operationUrl('oauth.start', ['params' => ['provider' => 'github']]));
    }

    public function testTypedManagementMethodsTakeHostAndPathFromTheDocument(): void
    {
        $d = self::today();
        $d['management_api'] = 'https://mgmt.foxlogin.app';
        $d['operations']['users.get'] = ['method' => 'GET', 'path' => '/v2/apps/{app_id}/people/{user_id}', 'server' => 'management'];
        $f = new FakeFox($d, ['GET mgmt.foxlogin.app/v2/apps/app_1/people/usr%2F1' => [200, self::user('EU')]]);
        $admin = new FoxLoginAdmin(['secretKey' => 'sk_live_eu_x', 'httpClient' => $f->client]);
        self::assertSame('usr_eu_1', $admin->getUser('app_1', 'usr/1')->id);
        self::assertSame(['api.foxlogin.app'], $f->docHosts());
    }

    public function testDiscoveryDownWithoutACopyUsesTheBuiltIns(): void
    {
        $f = new FakeFox(null, [
            'POST eu.auth.foxlogin.app/v1/client/sign_in' => [200, self::session(self::user('EU'))],
            'POST /v1/client/locate' => [404, []],
        ]);
        $f->docStatus = 503;
        $fox = new FoxLogin(['publishableKey' => 'pk_live_eu_x', 'httpClient' => $f->client]);
        $fox->signIn(['email' => 'a@example.com', 'password' => 'pw']);
        self::assertSame('signed_in', $fox->state()['status']);
        self::assertSame('https://api.foxlogin.app', $fox->getDiscovery()['management_api']);
        // A failed read is not repeated for every call.
        self::assertCount(1, $f->docs());

        // A network error (not an HTTP answer) is the same.
        $down = new FakeFox();
        $down->networkError = true;
        $admin = new FoxLoginAdmin(['secretKey' => 'sk_live_eu_x', 'httpClient' => $down->client]);
        self::assertSame('not_found', self::code(fn () => $admin->getUser('app_1', 'u1')));
        self::assertSame(['api.foxlogin.app/v1/applications/app_1/users/u1'], $down->api());
    }

    public function testDiscoveryDownAfterAGoodReadKeepsTheLastCopyAlsoFromStorage(): void
    {
        $routes = [
            'POST /v1/client/locate' => [200, ['region' => 'US', 'host' => 'https://us-east.auth.foxlogin.app']],
            'POST us-east.auth.foxlogin.app/v1/client/sign_in' => [200, self::session(self::user('US'))],
            'GET us-east.auth.foxlogin.app/v1/client/profile' => [200, self::user('US')],
        ];
        $f = new FakeFox(self::withUsRegion(), $routes);
        $storage = new MemoryStorage();
        $fox = new FoxLogin(['publishableKey' => 'pk_live_eu_x', 'httpClient' => $f->client, 'storage' => $storage]);
        $later = self::clock($fox);
        $fox->signIn(['email' => 'sam@example.com', 'password' => 'pw']);
        $f->docStatus = 503;
        $later(301); // older than max-age: revalidated, which fails
        $fox->getProfile();
        $fox->getProfile();
        self::assertSame(array_fill(0, 3, 'us-east.auth.foxlogin.app'), array_map(static fn (string $c): string => explode('/', $c)[0], array_slice($f->api(), 1)));
        self::assertCount(2, $f->docs());
        self::assertSame('https://us-east.auth.foxlogin.app', $fox->getDiscovery()['regions']['US']['host']);

        // A new process, Fox Login still down: the copy in storage.
        $down = new FakeFox(null, $routes);
        $down->docStatus = 503;
        $again = new FoxLogin(['publishableKey' => 'pk_live_eu_x', 'httpClient' => $down->client, 'storage' => $storage]);
        self::assertSame('https://us-east.auth.foxlogin.app', $again->getDiscovery()['regions']['US']['host']);
        self::assertSame('https://us-east.auth.foxlogin.app/v1/client/profile', $again->operationUrl('client.profile.get', ['region' => 'US']));
    }

    public function testADocumentNamingAHostOutsideFoxloginAppIsRefused(): void
    {
        foreach (['https://eu.auth.foxlogin.app.evil.example', 'https://evil.example', 'http://eu.auth.foxlogin.app', 'https://user@eu.auth.foxlogin.app'] as $evil) {
            foreach (['region', 'management', 'jwks'] as $part) {
                $d = self::today();
                match ($part) {
                    'region' => $d['regions']['EU']['host'] = $evil,
                    'management' => $d['management_api'] = $evil,
                    'jwks' => $d['jwks_uris'] = [$evil . '/.well-known/jwks.json'],
                };
                $used = (new FoxLogin(['publishableKey' => 'pk_live_eu_x', 'httpClient' => (new FakeFox($d))->client]))->getDiscovery();
                self::assertArrayNotHasKey('EU', $used['regions'], "{$part} {$evil}");
                self::assertSame('https://api.foxlogin.app', $used['management_api']);
            }
        }

        // After a good copy, a tampered one is not taken.
        $f = new FakeFox(self::withUsRegion());
        $admin = new FoxLoginAdmin(['secretKey' => 'sk_live_eu_x', 'httpClient' => $f->client, 'discoveryUrl' => 'https://api.foxlogin.app/']);
        $later = self::clock($admin);
        self::assertSame('https://us-east.auth.foxlogin.app', $admin->getDiscovery()['regions']['US']['host']);
        $f->doc['regions']['US']['host'] = 'https://collector.example';
        $f->etag = 'v2';
        $later(301);
        self::assertSame('https://us-east.auth.foxlogin.app', $admin->getDiscovery()['regions']['US']['host']);
        self::assertCount(2, $f->docs());
    }

    public function testOtherHostsOnlyWhenAllowedAndHttpOnlyForLocalhost(): void
    {
        $local = self::today();
        $local['management_api'] = 'http://localhost:8080';
        $local['regions']['EU']['host'] = 'http://localhost:8081';
        $local['regions']['EU']['jwks_uri'] = 'http://localhost:8081/.well-known/jwks.json';
        $local['jwks_uris'] = [$local['regions']['EU']['jwks_uri']];
        // Not allowed: refused.
        self::assertArrayNotHasKey('EU', (new FoxLogin(['publishableKey' => 'pk_live_eu_x', 'httpClient' => (new FakeFox($local))->client]))->getDiscovery()['regions']);
        // A custom baseUrl trusts its own host (all ports of it).
        $f = new FakeFox($local, ['GET localhost:8081/v1/client/ip' => [200, ['country' => 'DE', 'sign_up_allowed' => true, 'sign_in_allowed' => true, 'ip_check' => false]]]);
        $fox = new FoxLogin(['publishableKey' => 'pk_live_eu_x', 'baseUrl' => 'http://localhost:8081', 'httpClient' => $f->client]);
        self::assertSame('http://localhost:8081', $fox->getDiscovery()['regions']['EU']['host']);
        $fox->checkIp();
        self::assertSame('http://localhost:8081/.well-known/foxlogin-configuration', (string) $f->docs()[0]->getUri());
        // allowedHosts: https anywhere listed; http still only on localhost.
        $staging = self::today();
        $staging['regions']['EU']['host'] = 'https://eu.auth.staging.example';
        self::assertSame('https://eu.auth.staging.example', (new FoxLogin(['publishableKey' => 'pk_live_eu_x', 'httpClient' => (new FakeFox($staging))->client, 'allowedHosts' => ['eu.auth.staging.example']]))->getDiscovery()['regions']['EU']['host']);
        $staging['regions']['EU']['host'] = 'http://eu.auth.staging.example';
        self::assertArrayNotHasKey('EU', (new FoxLogin(['publishableKey' => 'pk_live_eu_x', 'httpClient' => (new FakeFox($staging))->client, 'allowedHosts' => ['eu.auth.staging.example']]))->getDiscovery()['regions']);
        // The host check itself: userinfo and a look-alike suffix are refused.
        $policy = new HostPolicy();
        self::assertTrue($policy->allows('https://foxlogin.app'));
        self::assertFalse($policy->allows('https://notfoxlogin.app'));
    }

    public function testEtagRevalidationAfterMaxAgeAnd304KeepsTheCopy(): void
    {
        $f = new FakeFox(self::withUsRegion(), ['GET api.foxlogin.app/v1/applications' => [200, ['data' => []]]]);
        $f->cacheControl = 'public, max-age=60';
        $admin = new FoxLoginAdmin(['secretKey' => 'sk_live_eu_x', 'httpClient' => $f->client, 'discoveryUrl' => 'https://api.foxlogin.app/.well-known/foxlogin-configuration']);
        $later = self::clock($admin);
        $admin->listApplications();
        $later(59);
        $admin->listApplications();
        self::assertCount(1, $f->docs(), 'fresh for max-age=60');
        $later(61);
        $admin->listApplications();
        $docs = $f->docs();
        self::assertCount(2, $docs);
        self::assertSame('', $docs[0]->getHeaderLine('If-None-Match'));
        self::assertSame('"v1"', $docs[1]->getHeaderLine('If-None-Match'));
        // 304: the copy stays and is fresh again.
        self::assertSame('https://us-east.auth.foxlogin.app', $admin->getDiscovery()['regions']['US']['host']);
        $later(91);
        $admin->listApplications();
        self::assertCount(2, $f->docs());
        // A changed document (new ETag) replaces the copy on the next revalidation.
        $f->etag = 'v2';
        $f->doc = self::today();
        $later(123);
        self::assertArrayNotHasKey('US', $admin->getDiscovery()['regions']);
    }

    public function testVerifyTokenUsesTheDocumentsKeySetsAndIssuer(): void
    {
        $pair = sodium_crypto_sign_keypair();
        $jwk = ['kty' => 'OKP', 'crv' => 'Ed25519', 'kid' => 'us-v1', 'alg' => 'EdDSA', 'use' => 'sig', 'x' => rtrim(strtr(base64_encode(sodium_crypto_sign_publickey($pair)), '+/', '-_'), '=')];
        $f = new FakeFox(self::today(), [
            'GET eu.auth.foxlogin.app/.well-known/jwks.json' => [200, ['keys' => []]],
            'GET tr.auth.foxlogin.app/.well-known/jwks.json' => [200, ['keys' => []]],
            'GET us-east.auth.foxlogin.app/.well-known/jwks.json' => [200, ['keys' => [$jwk]]],
        ]);
        $now = time();
        $sign = static fn (string $issuer, string $kid = 'us-v1'): string => JWT::encode(
            ['iss' => $issuer, 'sub' => 'usr_us_1', 'rgn' => 'US', 'app' => 'app_1', 'iat' => $now, 'exp' => $now + 600],
            base64_encode(sodium_crypto_sign_secretkey($pair)),
            'EdDSA',
            $kid
        );
        $token = $sign('https://id.foxlogin.app');
        $later = self::clock(Discovery::shared(Discovery::DEFAULT_BASE_URL, new HostPolicy([null], []), $f->client));
        // Today's document has no US region: the key is unknown.
        self::assertSame('invalid_token', self::code(fn () => TokenVerifier::verifyToken($token, ['httpClient' => $f->client])));
        // The region is added: an unknown kid reads the document again (once its copy is older
        // than the 30 s cooldown), then its key sets.
        $f->doc = self::withUsRegion();
        $f->doc['issuer'] = 'https://id.foxlogin.app';
        $f->etag = 'v2';
        $later(31);
        self::assertSame('usr_us_1', TokenVerifier::verifyToken($token, ['httpClient' => $f->client, 'multiApp' => true])->sub);
        self::assertContains('us-east.auth.foxlogin.app/.well-known/jwks.json', $f->api());
        // The issuer is the document's: the default one is now refused, an explicit option wins.
        $other = $sign('https://api.foxlogin.app');
        self::assertSame('invalid_token', self::code(fn () => TokenVerifier::verifyToken($other, ['httpClient' => $f->client, 'multiApp' => true])));
        self::assertSame('usr_us_1', TokenVerifier::verifyToken($other, ['httpClient' => $f->client, 'issuer' => 'https://api.foxlogin.app', 'multiApp' => true])->sub);
        // An unknown kid within 30 s of the last read does not read the document again.
        $reads = count($f->docs());
        self::assertSame('invalid_token', self::code(fn () => TokenVerifier::verifyToken($sign('https://id.foxlogin.app', 'nobody'), ['httpClient' => $f->client, 'multiApp' => true])));
        self::assertCount($reads, $f->docs());
    }
}
