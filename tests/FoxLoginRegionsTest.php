<?php

declare(strict_types=1);

namespace FoxLogin\Tests;

use FoxLogin\FoxLogin;
use FoxLogin\FoxLoginError;
use FoxLogin\MemoryStorage;
use GuzzleHttp\Psr7\Response;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\RequestInterface;

/**
 * Calls after sign-in go to the region the account lives in. Two regions answer; the publishable
 * key is an EU key (the entry host is EU) and the account lives in TR. A TR access token is not
 * valid at the EU host (each region signs with its own key), so EU answers every call made with
 * it `401 invalid_token`, as the server does.
 */
final class FoxLoginRegionsTest extends TestCase
{
    private const KEY = 'pk_live_eu_x';
    private const EU = 'eu.auth.foxlogin.app';
    private const TR = 'tr.auth.foxlogin.app';

    private MockHttp $http;
    /** With true EU answers `409 wrong_region` instead of 401. */
    private bool $wrongRegion = false;
    /** @var array<int, string> Host of every call made with the session, in order. */
    private array $signedInHosts = [];

    protected function setUp(): void
    {
        $this->http = new MockHttp();
        $this->http->router = fn (RequestInterface $r): Response => $this->answer($r);
    }

    private static function b64(string $s): string
    {
        return rtrim(strtr(base64_encode($s), '+/', '-_'), '=');
    }

    private static function token(int $n): string
    {
        return self::b64('{"alg":"EdDSA","kid":"tr-v1"}') . '.' . self::b64('{"sub":"usr_tr_1","rgn":"TR","n":' . $n . '}') . '.sig';
    }

    /** @return array<string, mixed> */
    private static function user(string $region = 'TR', string $id = 'usr_tr_1'): array
    {
        return array_merge(Fixtures::user(), ['id' => $id, 'region' => $region, 'country' => 'TR']);
    }

    /** @return array<string, mixed> */
    private static function pair(int $n): array
    {
        return ['session_id' => 'ses_tr_1', 'access_token' => self::token($n), 'refresh_token' => "rt{$n}",
            'token_type' => 'Bearer', 'expires_in' => 600];
    }

    /** @param array<string, mixed>|null $body */
    private static function json(int $status, ?array $body): Response
    {
        return new Response($status, [], $body !== null ? json_encode($body, JSON_THROW_ON_ERROR) : null);
    }

    private function answer(RequestInterface $r): Response
    {
        $host = $r->getUri()->getHost();
        $path = $r->getUri()->getPath();
        $signedIn = $r->hasHeader('Authorization') || $path === '/v1/client/token' || $path === '/v1/client/sign_out';
        if ($signedIn) {
            $this->signedInHosts[] = $host;
        }
        if ($path === '/v1/client/app') {
            return self::json(200, ['id' => 'app_1', 'regions' => ['hosts' => ['EU' => 'https://' . self::EU, 'TR' => 'https://' . self::TR],
                'countries' => ['TR' => 'TR'], 'default' => 'EU']]);
        }
        if ($path === '/v1/client/locate') {
            return self::json(200, ['region' => 'TR', 'host' => 'https://' . self::TR]);
        }
        if ($host === self::EU && $signedIn) {
            return $this->wrongRegion
                ? self::json(409, ['error' => ['code' => 'wrong_region', 'message' => 'other region',
                    'details' => ['region' => 'TR', 'host' => 'https://' . self::TR]]])
                : self::json(401, ['error' => ['code' => 'invalid_token', 'message' => 'invalid']]);
        }
        if ($host !== self::TR) {
            return self::json(500, ['error' => ['code' => 'unexpected_host', 'message' => "{$path} reached {$host}"]]);
        }
        switch ($r->getMethod() . ' ' . $path) {
            case 'POST /v1/client/sign_in':
                return self::json(200, ['status' => 'mfa_required', 'mfa_token' => 'mfa_1', 'factors' => ['totp']]);
            case 'POST /v1/client/sign_in/mfa':
                return self::json(200, array_merge(['user' => self::user()], self::pair(1)));
            case 'GET /v1/client/profile':
            case 'PATCH /v1/client/profile':
                return self::json(200, self::user());
            case 'POST /v1/client/step_up':
                return self::json(200, ['session_id' => 'ses_tr_1', 'access_token' => self::token(2), 'expires_in' => 600,
                    'auth_time' => 1, 'amr' => ['pwd'], 'mfa' => false]);
            case 'POST /v1/client/mfa/totp/setup':
                return self::json(200, ['secret' => 'S', 'otpauth_url' => 'otpauth://x']);
            case 'POST /v1/client/mfa/totp/enable':
                return self::json(200, ['recovery_codes' => ['r1']]);
            case 'POST /v1/client/mfa/sms/setup':
            case 'POST /v1/client/mfa/sms/send':
                return self::json(202, ['status' => 'code_sent']);
            case 'POST /v1/client/passkeys/register/start':
                return self::json(200, ['passkey_token' => 'pkt_1', 'options' => ['publicKey' => new \stdClass()], 'expires_in' => 300]);
            case 'GET /v1/client/passkeys':
                return self::json(200, ['data' => []]);
            case 'POST /v1/client/token':
                return self::json(200, self::pair(3));
            case 'POST /v1/client/sign_out':
                return new Response(204);
        }
        return self::json(404, ['error' => ['code' => 'not_found', 'message' => $r->getMethod() . ' ' . $path]]);
    }

    /**
     * A session as an earlier version stored it.
     *
     * @param array<string, mixed>|null $user
     */
    private static function stored(?string $host = null, ?array $user = null, ?string $accessToken = null): MemoryStorage
    {
        $data = ['user' => $user ?? self::user(), 'refresh_token' => 'rt0', 'access_token' => $accessToken ?? self::token(0),
            'expires_at' => (int) (microtime(true) * 1000) + 600_000, 'session_id' => 'ses_tr_1'];
        if ($host !== null) {
            $data['host'] = $host;
        }
        $storage = new MemoryStorage();
        $storage->set('foxlogin:' . self::KEY, json_encode($data, JSON_THROW_ON_ERROR));
        return $storage;
    }

    private function fox(?MemoryStorage $storage = null): FoxLogin
    {
        return new FoxLogin(['publishableKey' => self::KEY, 'httpClient' => $this->http->client, 'storage' => $storage ?? new MemoryStorage()]);
    }

    private static function useAccount(FoxLogin $fox): void
    {
        $fox->getProfile();
        $fox->updateProfile(['name' => 'Elif K.']);
        $fox->stepUp(['password' => 'pw']);
        $fox->setupTotp();
        $fox->enableTotp(['code' => '123456']);
        $fox->setupSmsMfa(['phone' => '+905321234567']);
        $fox->sendSmsMfaCode();
        $fox->startPasskeyRegistration();
        $fox->listPasskeys();
        self::assertNotNull($fox->refresh(), 'refresh keeps the session');
        self::assertSame('signed_in', $fox->state()['status']);
        $fox->signOut();
    }

    public function testATrAccountSignedInThroughTheEuKeyUsesTrForEveryCallAfterSignIn(): void
    {
        $fox = $this->fox();
        self::assertSame('mfa_required', $fox->signIn(['email' => 'elif@example.com', 'password' => 'pw'])['status']);
        $fox->verifyMfa(['mfaToken' => 'mfa_1', 'code' => '123456']);
        self::assertSame('https://' . self::TR, $fox->accountHost());
        self::useAccount($fox);
        self::assertGreaterThanOrEqual(11, count($this->signedInHosts));
        self::assertSame([self::TR], array_values(array_unique($this->signedInHosts)));
    }

    public function testAStoredTrSessionWhoseHostIsTheEuEntryHostIsUsedAtTr(): void
    {
        self::useAccount($this->fox(self::stored('https://' . self::EU)));
        self::assertSame([self::TR], array_values(array_unique($this->signedInHosts)));
    }

    public function testWithoutARegionOnTheUserTheTokenRgnThenTheUsrIdNamesTheRegion(): void
    {
        foreach ([self::token(0), 'opaque'] as $access) {
            $this->signedInHosts = [];
            $fox = $this->fox(self::stored(null, self::user(''), $access));
            $fox->stepUp(['password' => 'pw']);
            $fox->setupTotp();
            self::assertSame([self::TR, self::TR], $this->signedInHosts, $access);
        }
    }

    public function testAUsrIdWithAServerNumberNamesTheRegionToo(): void
    {
        // User ids name the server that made them (`usr_tr1_…`); older ids the region only.
        foreach (['usr_tr1_k3j9ab', 'usr_tr12_k3j9ab', 'usr_tr_k3j9ab'] as $id) {
            $this->signedInHosts = [];
            $fox = $this->fox(self::stored(null, self::user('', $id), 'opaque'));
            $fox->stepUp(['password' => 'pw']);
            self::assertSame([self::TR], $this->signedInHosts, $id);
        }
    }

    public function testACallAfterSignInFollows409WrongRegionOnceAndRemembersTheHost(): void
    {
        $this->wrongRegion = true;
        $storage = self::stored('https://' . self::EU, self::user('', 'usr_1'), 'opaque');
        $fox = $this->fox($storage);
        $fox->stepUp(['password' => 'pw']);
        self::assertSame([self::EU, self::TR], $this->signedInHosts);
        $fox->setupTotp();
        self::assertSame([self::EU, self::TR, self::TR], $this->signedInHosts);
        self::assertSame('https://' . self::TR, $fox->accountHost());
        // Remembered across restarts.
        self::assertSame('https://' . self::TR, $this->fox($storage)->accountHost());

        // Another error is not retried.
        $this->wrongRegion = false;
        $this->signedInHosts = [];
        $other = $this->fox(self::stored('https://' . self::EU, self::user('', 'usr_1'), 'opaque'));
        try {
            $other->stepUp(['password' => 'pw']);
            self::fail('expected invalid_token');
        } catch (FoxLoginError $e) {
            self::assertSame('invalid_token', $e->getErrorCode());
        }
        self::assertSame([self::EU], $this->signedInHosts);
    }

    public function testAnEuAccountWithABaseUrlOverrideStaysOnThatHost(): void
    {
        $seen = [];
        $this->http->router = function (RequestInterface $r) use (&$seen): Response {
            $u = $r->getUri();
            $seen[] = $u->getScheme() . '://' . $u->getHost() . ':' . $u->getPort();
            return self::json(200, ['secret' => 'S', 'otpauth_url' => 'otpauth://x']);
        };
        $fox = new FoxLogin(['publishableKey' => self::KEY, 'baseUrl' => 'http://localhost:8081/', 'httpClient' => $this->http->client,
            'storage' => self::stored(null, self::user('EU', 'usr_eu_1'))]);
        $fox->setupTotp();
        self::assertSame(['http://localhost:8081'], $seen);
    }
}
