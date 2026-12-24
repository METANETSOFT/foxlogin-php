<?php

declare(strict_types=1);

namespace FoxLogin\Tests;

use FoxLogin\FoxLogin;
use FoxLogin\FoxLoginError;
use FoxLogin\Frontend\FoxLoginFrontend;
use FoxLogin\Frontend\Hosted;
use FoxLogin\Frontend\MagicLink;
use FoxLogin\MemoryStorage;
use FoxLogin\PhpSessionStorage;
use FoxLogin\SessionStorage;
use GuzzleHttp\Psr7\Response;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\RequestInterface;

/** Magic links with PKCE (1.12.1): the kept verifier, the caller's own one, the six-digit code. */
final class MagicLinkTest extends TestCase
{
    private const STORE_KEY = 'foxlogin:pk_live_eu_x:magic';
    private const CB = 'https://a.example/cb';
    private const LOCATE = '/v1/client/locate';
    private const SEND = '/v1/client/sign_in/magic_link';
    private const VERIFY = '/v1/client/sign_in/magic_link/verify';
    private const CODE = '/v1/client/sign_in/magic_link/code';
    private const LINK = ['fox_magic' => 'fxm_1', 'fox_region' => 'TR'];
    private const MINUTE = 60_000;

    private MockHttp $http;
    private MemoryStorage $storage;
    /** @var array<string, array{0: int, 1: array<string, mixed>}> path -> [status, body] */
    private array $routes;

    protected function setUp(): void
    {
        $this->storage = new MemoryStorage();
        $this->routes = [
            self::LOCATE => [200, ['region' => 'TR', 'host' => 'https://tr.auth.foxlogin.app']],
            self::SEND => [202, ['status' => 'link_sent']],
            self::VERIFY => [200, Fixtures::session(1)],
            self::CODE => [200, Fixtures::session(1)],
        ];
        $this->http = new MockHttp();
        $this->http->router = function (RequestInterface $r): Response {
            [$status, $body] = $this->routes[$r->getUri()->getPath()] ?? [404, ['error' => ['code' => 'not_found', 'message' => 'no']]];
            return new Response($status, [], json_encode($body, JSON_THROW_ON_ERROR));
        };
    }

    private function fox(?SessionStorage $storage = null): FoxLogin
    {
        return new FoxLogin(['publishableKey' => 'pk_live_eu_x', 'httpClient' => $this->http->client, 'storage' => $storage ?? $this->storage]);
    }

    private function refuse(string $path, string $code): void
    {
        $this->routes[$path] = [400, ['error' => ['code' => $code, 'message' => 'no']]];
    }

    /** @return array<string, mixed> the last body sent to `$path` */
    private function sent(string $path): array
    {
        $found = null;
        foreach ($this->http->requests as $entry) {
            if ($entry['request']->getUri()->getPath() === $path) {
                $found = $entry['request'];
            }
        }
        self::assertNotNull($found, "nothing was sent to {$path}");
        self::assertSame('tr.auth.foxlogin.app', $found->getUri()->getHost());
        return json_decode((string) $found->getBody(), true, 512, JSON_THROW_ON_ERROR);
    }

    /** @return array{v: string, at: int} */
    private function kept(): array
    {
        return json_decode((string) $this->storage->get(self::STORE_KEY), true, 512, JSON_THROW_ON_ERROR);
    }

    /** Moves the last request `$ms` milliseconds into the past. */
    private function age(int $ms): void
    {
        $kept = $this->kept();
        $this->storage->set(self::STORE_KEY, json_encode(['v' => $kept['v'], 'at' => $kept['at'] - $ms], JSON_THROW_ON_ERROR));
    }

    private static function s256(string $verifier): string
    {
        return rtrim(strtr(base64_encode(hash('sha256', $verifier, true)), '+/', '-_'), '=');
    }

    private static function expectCode(string $code, \Closure $call): FoxLoginError
    {
        try {
            $call();
        } catch (FoxLoginError $e) {
            self::assertSame($code, $e->getErrorCode());
            return $e;
        }
        self::fail("expected {$code}");
    }

    private static function send(FoxLogin $fox): void
    {
        self::assertSame(['status' => 'link_sent'], $fox->sendMagicLink(['email' => 'a@b.com', 'redirectUri' => self::CB]));
    }

    public function testChallengeIsTheRfc7636One(): void
    {
        // RFC 7636, Appendix B.
        self::assertSame('E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM', Hosted::pkceChallenge('dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk'));
        $pkce = FoxLogin::createPkce();
        self::assertSame(43, strlen($pkce['verifier']));
        self::assertSame(self::s256($pkce['verifier']), $pkce['challenge']);
        self::assertNotSame($pkce['verifier'], FoxLogin::createPkce()['verifier']);
    }

    public function testSendKeepsAVerifierAndSendsItsChallenge(): void
    {
        $before = (int) (microtime(true) * 1000);
        self::send($this->fox());
        $kept = $this->kept();
        self::assertSame(['v', 'at'], array_keys($kept));
        self::assertSame(43, strlen($kept['v']));
        self::assertGreaterThanOrEqual($before, $kept['at']);
        self::assertLessThanOrEqual((int) (microtime(true) * 1000), $kept['at']);
        self::assertSame(['email' => 'a@b.com', 'redirect_uri' => self::CB, 'code_challenge' => self::s256($kept['v'])], $this->sent(self::SEND));
    }

    public function testTheVerifierIsKeptBeforeTheRequest(): void
    {
        $this->refuse(self::SEND, 'rate_limited');
        self::expectCode('rate_limited', fn () => $this->fox()->sendMagicLink(['email' => 'a@b.com', 'redirectUri' => self::CB]));
        self::assertSame(self::s256($this->kept()['v']), $this->sent(self::SEND)['code_challenge']);
    }

    public function testAskingAgainKeepsTheVerifierFor15MoreMinutes(): void
    {
        self::send($this->fox());
        $first = $this->kept()['v'];
        $this->age(14 * self::MINUTE);
        $old = $this->kept()['at'];
        self::send($this->fox());
        self::assertSame($first, $this->kept()['v']);
        self::assertGreaterThanOrEqual($old + 14 * self::MINUTE, $this->kept()['at']);
        self::assertSame(self::s256($first), $this->sent(self::SEND)['code_challenge']);
    }

    public function testAnExpiredVerifierIsReplacedAndNotSent(): void
    {
        self::send($this->fox());
        $first = $this->kept()['v'];
        $this->age(15 * self::MINUTE);
        $this->refuse(self::VERIFY, 'invalid_link');
        self::expectCode('invalid_link', fn () => $this->fox()->signInWithMagicLink(['token' => 'fxm_1', 'region' => 'TR']));
        self::assertSame(['token' => 'fxm_1'], $this->sent(self::VERIFY));
        self::send($this->fox());
        self::assertNotSame($first, $this->kept()['v']);
        self::assertSame(self::s256($this->kept()['v']), $this->sent(self::SEND)['code_challenge']);
    }

    public function testAMalformedValueCountsAsNone(): void
    {
        $now = (int) (microtime(true) * 1000);
        $v = str_repeat('a', 43);
        $malformed = [
            '', 'not json', 'null', '[]', '"text"', '{}', '{"v":1,"at":' . $now . '}', '{"v":"","at":' . $now . '}',
            '{"v":"too-short","at":' . $now . '}', '{"v":"' . $v . '"}', '{"v":"' . $v . '","at":"' . $now . '"}',
            '{"v":"' . $v . '","at":true}', '{"v":"' . $v . '\n","at":' . $now . '}',
        ];
        foreach ($malformed as $raw) {
            $this->http->requests = [];
            $this->storage->set(self::STORE_KEY, $raw);
            self::expectCode('magic_link_not_started', fn () => $this->fox()->signInWithMagicLinkCode(['email' => 'a@b.com', 'code' => '123456']));
            self::assertSame([], $this->http->requests, $raw);
            self::send($this->fox());
            self::assertSame(self::s256($this->kept()['v']), $this->sent(self::SEND)['code_challenge'], $raw);
        }
    }

    public function testTheLinkSendsTheVerifierAndClearsItOnSuccess(): void
    {
        $calls = [
            'handleRedirect' => fn (FoxLogin $fox) => $fox->handleRedirect(self::LINK, 'kept-for-something-else'),
            'handleMagicLinkRedirect' => fn (FoxLogin $fox) => MagicLink::handleMagicLinkRedirect($fox, self::LINK),
            'signInWithMagicLink' => fn (FoxLogin $fox) => $fox->signInWithMagicLink(['token' => 'fxm_1', 'region' => 'TR']),
        ];
        foreach (['signed_in' => Fixtures::session(1), 'mfa_required' => ['status' => 'mfa_required', 'mfa_token' => 'mfa_1']] as $status => $answer) {
            $this->routes[self::VERIFY] = [200, $answer];
            foreach ($calls as $name => $call) {
                self::send($this->fox());
                $verifier = $this->kept()['v'];
                self::assertSame($status, $call($this->fox())['status'] ?? null, $name);
                self::assertSame(['token' => 'fxm_1', 'code_verifier' => $verifier], $this->sent(self::VERIFY), $name);
                self::assertNull($this->storage->get(self::STORE_KEY), $name);
            }
        }
    }

    public function testTheLinkKeepsTheVerifierOnAnError(): void
    {
        self::send($this->fox());
        $kept = $this->storage->get(self::STORE_KEY);
        foreach (['link_other_browser', 'invalid_link'] as $code) {
            $this->refuse(self::VERIFY, $code);
            self::assertSame(400, self::expectCode($code, fn () => $this->fox()->handleRedirect(self::LINK))->getStatus());
            self::assertSame($kept, $this->storage->get(self::STORE_KEY));
        }
        $this->routes[self::VERIFY] = [200, Fixtures::session(1)];
        self::assertSame('signed_in', $this->fox()->handleRedirect(self::LINK)['status'] ?? null);
    }

    public function testAClientThatDidNotAskSendsNoVerifier(): void
    {
        $this->refuse(self::VERIFY, 'link_other_browser');
        $fox = $this->fox(new MemoryStorage());
        self::expectCode('link_other_browser', fn () => $fox->handleRedirect(self::LINK));
        self::assertSame(['token' => 'fxm_1'], $this->sent(self::VERIFY));
        self::assertNull($fox->user());
    }

    public function testTheCodeSignsInWithTheVerifier(): void
    {
        foreach (['signed_in' => Fixtures::session(1), 'mfa_required' => ['status' => 'mfa_required', 'mfa_token' => 'mfa_1']] as $status => $answer) {
            self::send($this->fox());
            $verifier = $this->kept()['v'];
            $this->refuse(self::CODE, 'invalid_code');
            self::expectCode('invalid_code', fn () => $this->fox()->signInWithMagicLinkCode(['email' => 'a@b.com', 'code' => '000000']));
            self::assertSame($verifier, $this->kept()['v']);
            $this->routes[self::CODE] = [200, $answer];
            self::assertSame($status, $this->fox()->signInWithMagicLinkCode(['email' => 'a@b.com', 'code' => '482913'])['status']);
            self::assertSame(['email' => 'a@b.com', 'code' => '482913', 'code_verifier' => $verifier], $this->sent(self::CODE));
            self::assertNull($this->storage->get(self::STORE_KEY));
        }
    }

    public function testTheCodeWithoutAVerifierSendsNothing(): void
    {
        $call = fn () => $this->fox()->signInWithMagicLinkCode(['email' => 'a@b.com', 'code' => '482913']);
        $e = self::expectCode('magic_link_not_started', $call);
        self::assertSame(0, $e->getStatus());
        self::assertFalse($e->isRetryable());
        self::assertSame('This browser did not ask for a sign-in link, or asked more than 15 minutes ago. Send a new link.', $e->getMessage());
        self::assertSame([], $this->http->requests);

        self::send($this->fox());
        $this->age(15 * self::MINUTE);
        $sent = count($this->http->requests);
        self::expectCode('magic_link_not_started', $call);
        self::assertCount($sent, $this->http->requests);
    }

    public function testTheCallersOwnVerifierStoresAndClearsNothing(): void
    {
        $pkce = FoxLogin::createPkce();
        $this->fox()->sendMagicLink(['email' => 'a@b.com', 'redirectUri' => self::CB, 'codeChallenge' => $pkce['challenge']]);
        self::assertSame($pkce['challenge'], $this->sent(self::SEND)['code_challenge']);
        self::assertNull($this->storage->get(self::STORE_KEY));

        // A verifier the client keeps for its own request is neither used nor removed.
        self::send($this->fox());
        $kept = $this->storage->get(self::STORE_KEY);
        $own = $pkce['verifier'];
        MagicLink::handleMagicLinkRedirect($this->fox(), self::LINK, ['codeVerifier' => $own]);
        self::assertSame(['token' => 'fxm_1', 'code_verifier' => $own], $this->sent(self::VERIFY));
        $this->fox()->signInWithMagicLink(['token' => 'fxm_2', 'region' => 'TR', 'codeVerifier' => $own]);
        self::assertSame(['token' => 'fxm_2', 'code_verifier' => $own], $this->sent(self::VERIFY));
        $this->fox()->signInWithMagicLinkCode(['email' => 'a@b.com', 'code' => '482913', 'codeVerifier' => $own]);
        self::assertSame(['email' => 'a@b.com', 'code' => '482913', 'code_verifier' => $own], $this->sent(self::CODE));
        self::assertSame($kept, $this->storage->get(self::STORE_KEY));
    }

    /** One client per request, as a PHP page has it: the second finds the verifier in the visitor's session. */
    public function testASecondClientOnThePhpSessionFindsTheVerifier(): void
    {
        $_SESSION = [];
        self::send($this->fox(new PhpSessionStorage()));
        $verifier = json_decode($_SESSION[self::STORE_KEY], true, 512, JSON_THROW_ON_ERROR)['v'];
        $next = $this->fox(new PhpSessionStorage());
        self::assertSame('signed_in', $next->handleRedirect(self::LINK)['status'] ?? null);
        self::assertSame($verifier, $this->sent(self::VERIFY)['code_verifier']);
        self::assertArrayNotHasKey(self::STORE_KEY, $_SESSION);
        self::assertSame('at1', $this->fox(new PhpSessionStorage())->getToken());
        $_SESSION = [];
    }

    public function testTheFeatureUnitWorksOnTheCoreClient(): void
    {
        $core = fn () => new FoxLoginFrontend(['publishableKey' => 'pk_live_eu_x', 'httpClient' => $this->http->client, 'storage' => $this->storage]);
        MagicLink::sendMagicLink($core(), ['email' => 'a@b.com', 'redirectUri' => self::CB]);
        $verifier = $this->kept()['v'];
        self::assertSame('signed_in', MagicLink::signInWithMagicLinkCode($core(), ['email' => 'a@b.com', 'code' => '482913'])['status']);
        self::assertSame($verifier, $this->sent(self::CODE)['code_verifier']);
        self::assertNull(MagicLink::handleMagicLinkRedirect($core(), ['fox_code' => 'c']));
    }
}
