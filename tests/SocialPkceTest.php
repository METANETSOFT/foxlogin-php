<?php

declare(strict_types=1);

namespace FoxLogin\Tests;

use FoxLogin\FoxLoginError;
use FoxLogin\Frontend\FoxLoginFrontend;
use FoxLogin\Frontend\Hosted;
use FoxLogin\Frontend\Social;
use PHPUnit\Framework\TestCase;

/** fox-operations#4043: social sign-in always has state and PKCE. */
final class SocialPkceTest extends TestCase
{
    private const CB = 'https://a.example/cb';

    private function fox(): FoxLoginFrontend
    {
        return new FoxLoginFrontend(['publishableKey' => 'pk_live_eu_x']);
    }

    /** @return array<string, string> */
    private function query(string $url): array
    {
        parse_str((string) parse_url($url, PHP_URL_QUERY), $q);
        return $q;
    }

    public function testStartAlwaysHasOnePairAndUnstartedReturnsAreRefused(): void
    {
        $fox = $this->fox();
        $this->assertRefused($fox, ['fox_code' => 'attacker']);
        $this->assertRefused($fox, ['fox_status' => 'country_required', 'fox_ticket' => 't']);
        $a = $this->query(Social::googleSignInUrl($fox, ['redirectUri' => self::CB]));
        $b = $this->query(Social::oauthSignInUrl($fox, ['provider' => 'github', 'redirectUri' => self::CB]));
        self::assertSame([$a['state'], $a['code_challenge']], [$b['state'], $b['code_challenge']]);
        self::assertSame('S256', $a['code_challenge_method']);
        self::assertSame(43, strlen($a['code_challenge']));
        $this->assertRefused($fox, ['fox_code' => 'attacker']);
        $this->assertRefused($fox, ['fox_code' => 'attacker', 'state' => 'guess']);
        $r = Social::handleRedirect($fox, ['fox_status' => 'country_required', 'fox_ticket' => 't', 'state' => $a['state']]);
        self::assertSame('country_required', $r['status'] ?? null);
    }

    public function testTheExchangeSendsTheKeptOrTheCallersVerifier(): void
    {
        $http = new MockHttp();
        $error = ['error' => ['code' => 'stop', 'message' => 'stop']];
        $http->queue(400, $error);
        $http->queue(400, $error);
        $fox = new FoxLoginFrontend(['publishableKey' => 'pk_live_eu_x', 'httpClient' => $http->client]);
        $q = $this->query(Social::googleSignInUrl($fox, ['redirectUri' => self::CB]));
        try {
            Social::handleRedirect($fox, ['fox_code' => 'c1', 'state' => $q['state']]);
            self::fail('the mock refuses');
        } catch (FoxLoginError $e) {
        }
        self::assertSame($q['code_challenge'], Hosted::pkceChallenge($http->lastRequestBody()['code_verifier']));
        try {
            Social::handleRedirect($fox, ['fox_code' => 'c2', 'state' => 's1'], 's1', 'callers-verifier');
            self::fail('the mock refuses');
        } catch (FoxLoginError $e) {
        }
        self::assertSame(['code' => 'c2', 'code_verifier' => 'callers-verifier'], $http->lastRequestBody());
    }

    public function testCodeChallengeNeedsState(): void
    {
        $this->expectException(FoxLoginError::class);
        Social::googleSignInUrl($this->fox(), ['redirectUri' => self::CB, 'codeChallenge' => 'c']);
    }

    /** @param array<string, string> $query */
    private function assertRefused(FoxLoginFrontend $fox, array $query): void
    {
        try {
            Social::handleRedirect($fox, $query);
            self::fail('accepted');
        } catch (FoxLoginError $e) {
            self::assertStringContainsString('did not start', $e->getMessage());
        }
    }
}
