<?php

declare(strict_types=1);

namespace FoxLogin\Tests;

use Firebase\JWT\Key;
use FoxLogin\FoxLoginError;
use FoxLogin\SessionClaims;
use FoxLogin\TokenVerifier;
use GuzzleHttp\Client;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Middleware;
use GuzzleHttp\Psr7\Response;
use PHPUnit\Framework\TestCase;

/**
 * SDK contract 0.10 verification: key by `kid`, the key's own algorithm, ML-DSA-44 keys (this
 * SDK fails closed on them), the pinned algorithm, registered claims, the JWKS cache and
 * `requireFreshAuth`.
 */
final class TokenVerifierV010Test extends TestCase
{
    private const JWKS_URL = 'https://jwks.test/.well-known/jwks.json';

    /** @var array<string, array{pk: string, sk: string}> */
    private array $keys = [];

    protected function setUp(): void
    {
        TokenVerifier::clearCache();
        foreach (['eu-v1', 'eu-v2'] as $kid) {
            $pair = sodium_crypto_sign_keypair();
            $this->keys[$kid] = ['pk' => sodium_crypto_sign_publickey($pair), 'sk' => sodium_crypto_sign_secretkey($pair)];
        }
    }

    private static function b64(string $raw): string
    {
        return rtrim(strtr(base64_encode($raw), '+/', '-_'), '=');
    }

    /**
     * @return array<string, mixed>
     */
    private function okp(string $kid, array $extra = []): array
    {
        return $extra + ['kty' => 'OKP', 'crv' => 'Ed25519', 'kid' => $kid, 'alg' => 'EdDSA', 'use' => 'sig', 'x' => self::b64($this->keys[$kid]['pk'])];
    }

    /**
     * @return array<string, mixed>
     */
    private static function fixture(): array
    {
        $raw = file_get_contents(__DIR__ . '/fixtures/rfc9964-ml-dsa-44.json');
        self::assertIsString($raw);
        $data = json_decode($raw, true);
        self::assertIsArray($data);
        return $data;
    }

    /**
     * @param array<string, mixed> $claims
     * @param array<string, mixed> $header
     */
    private function sign(array $claims, array $header = ['alg' => 'EdDSA', 'kid' => 'eu-v1'], string $signWith = 'eu-v1'): string
    {
        $input = self::b64(json_encode($header, JSON_THROW_ON_ERROR)) . '.' . self::b64(json_encode($claims, JSON_THROW_ON_ERROR));
        return $input . '.' . self::b64(sodium_crypto_sign_detached($input, $this->keys[$signWith]['sk']));
    }

    /**
     * @return array<string, mixed>
     */
    private static function claims(array $extra = []): array
    {
        $now = time();
        return $extra + [
            'iss' => TokenVerifier::ISSUER,
            'sub' => 'usr_eu_1',
            'rgn' => 'EU',
            'app' => 'app_1',
            'sid' => 'ses_1',
            'labels' => [],
            'iat' => $now,
            'exp' => $now + 600,
        ];
    }

    private static function expectInvalid(callable $fn, string $code = 'invalid_token', ?string $message = null): FoxLoginError
    {
        try {
            $fn();
        } catch (FoxLoginError $e) {
            self::assertSame($code, $e->getErrorCode(), $e->getMessage());
            if ($message !== null) {
                self::assertStringContainsString($message, $e->getMessage());
            }
            return $e;
        }
        self::fail("Expected a FoxLoginError {$code}.");
    }

    public function testPicksTheKeyByKidInAMultiKeySetAndReadsTheNewClaims(): void
    {
        $jwks = ['keys' => [$this->okp('eu-v1'), $this->okp('eu-v2'), self::fixture()['jwk']]];
        $token = $this->sign(self::claims([
            'amr' => ['pwd', 'totp'],
            'auth_time' => 1797000000,
            'mfa' => true,
            'mfa_time' => 1797000100,
            'email' => 'a@b.com',
            'email_verified' => true,
        ]), ['alg' => 'EdDSA', 'kid' => 'eu-v2', 'typ' => 'JWT'], 'eu-v2');

        $claims = TokenVerifier::verifyToken($token, ['keys' => $jwks, 'applicationId' => 'app_1']);
        self::assertSame(['pwd', 'totp'], $claims->amr);
        self::assertSame(1797000000, $claims->authTime);
        self::assertTrue($claims->mfa);
        self::assertSame(1797000100, $claims->mfaTime);
        self::assertSame('a@b.com', $claims->email);
        self::assertTrue($claims->emailVerified);

        // Tokens without the 0.10 claims still verify.
        $plain = TokenVerifier::verifyToken($this->sign(self::claims()), ['keys' => $jwks, 'multiApp' => true]);
        self::assertSame([], $plain->amr);
        self::assertNull($plain->authTime);
        self::assertFalse($plain->mfa);
        self::assertNull($plain->email);

        // Signed with eu-v1 but naming eu-v2: refused.
        $swapped = $this->sign(self::claims(), ['alg' => 'EdDSA', 'kid' => 'eu-v2'], 'eu-v1');
        self::expectInvalid(fn () => TokenVerifier::verifyToken($swapped, ['keys' => $jwks, 'multiApp' => true]), 'invalid_token', 'Signature');
    }

    public function testMlDsa44TokensFailClosedWithAClearMessage(): void
    {
        $fixture = self::fixture();
        $jwks = ['keys' => [$fixture['jwk']]];
        $keys = TokenVerifier::parseJwks($jwks);
        self::assertSame('ML-DSA-44', $keys[$fixture['jwk']['kid']]['alg']);
        self::assertSame(1312, strlen($keys[$fixture['jwk']['kid']]['key']));
        self::assertSame(hex2bin((string) $fixture['raw_public_key']), $keys[$fixture['jwk']['kid']]['key']);

        self::expectInvalid(
            fn () => TokenVerifier::verifyToken((string) $fixture['jws'], ['keys' => $jwks, 'multiApp' => true]),
            'invalid_token',
            'ML-DSA-44 is not available'
        );
    }

    public function testTheTokensAlgorithmMustBeItsKeysAlgorithm(): void
    {
        $fixture = self::fixture();
        $mlKid = (string) $fixture['jwk']['kid'];
        $jwks = ['keys' => [$this->okp('eu-v1'), $fixture['jwk']]];

        // An EdDSA token naming the ML-DSA key, and an ML-DSA token naming the Ed25519 key.
        $edOnMl = $this->sign(self::claims(), ['alg' => 'EdDSA', 'kid' => $mlKid]);
        self::expectInvalid(fn () => TokenVerifier::verifyToken($edOnMl, ['keys' => $jwks, 'multiApp' => true]), 'invalid_token', 'not the algorithm of its key');
        $mlOnEd = $this->sign(self::claims(), ['alg' => 'ML-DSA-44', 'kid' => 'eu-v1']);
        self::expectInvalid(fn () => TokenVerifier::verifyToken($mlOnEd, ['keys' => $jwks, 'multiApp' => true]), 'invalid_token', 'not the algorithm of its key');

        // A JWK whose alg does not fit its kind is left out.
        $odd = TokenVerifier::parseJwks(['keys' => [
            $this->okp('eu-v1', ['alg' => 'ML-DSA-44']),
            ['kty' => 'AKP', 'alg' => 'EdDSA', 'kid' => 'x', 'pub' => self::b64(str_repeat('a', 1312))],
            ['kty' => 'AKP', 'alg' => 'ML-DSA-44', 'kid' => 'short', 'pub' => self::b64('abc')],
            $this->okp('eu-v2', ['use' => 'enc']),
            ['kty' => 'RSA', 'kid' => 'rsa', 'n' => 'AQAB', 'e' => 'AQAB'],
        ]]);
        self::assertSame([], $odd);
    }

    public function testHeaderRulesAndThePinnedAlgorithm(): void
    {
        $jwks = ['keys' => [$this->okp('eu-v1'), self::fixture()['jwk']]];

        self::expectInvalid(fn () => TokenVerifier::verifyToken($this->sign(self::claims(), ['alg' => 'EdDSA']), ['keys' => $jwks, 'multiApp' => true]), 'invalid_token', 'no key id');
        self::expectInvalid(
            fn () => TokenVerifier::verifyToken($this->sign(self::claims(), ['alg' => 'EdDSA', 'kid' => 'eu-v1', 'crit' => ['exp']]), ['keys' => $jwks, 'multiApp' => true]),
            'invalid_token',
            'extension'
        );
        self::expectInvalid(
            fn () => TokenVerifier::verifyToken($this->sign(self::claims(), ['alg' => 'EdDSA', 'kid' => 'eu-v1', 'b64' => false]), ['keys' => $jwks, 'multiApp' => true])
        );
        self::expectInvalid(fn () => TokenVerifier::verifyToken($this->sign(self::claims(), ['alg' => 'RS256', 'kid' => 'eu-v1']), ['keys' => $jwks, 'multiApp' => true]));
        self::expectInvalid(fn () => TokenVerifier::verifyToken('a.b', ['keys' => $jwks, 'multiApp' => true]), 'invalid_token', 'Malformed');
        self::expectInvalid(fn () => TokenVerifier::verifyToken($this->sign(self::claims(), ['alg' => 'EdDSA', 'kid' => 'nope']), ['keys' => $jwks, 'multiApp' => true]), 'invalid_token', 'Unknown key id');

        $good = $this->sign(self::claims());
        self::assertSame('usr_eu_1', TokenVerifier::verifyToken($good, ['keys' => $jwks, 'algorithm' => 'EdDSA', 'multiApp' => true])->sub);
        self::expectInvalid(
            fn () => TokenVerifier::verifyToken($good, ['keys' => $jwks, 'algorithm' => 'ML-DSA-44', 'multiApp' => true]),
            'invalid_token',
            "The application's tokens are signed with ML-DSA-44; this token uses EdDSA."
        );
        $bad = self::expectInvalid(fn () => TokenVerifier::verifyToken($good, ['keys' => $jwks, 'algorithm' => 'RS256', 'multiApp' => true]), 'invalid_option');
        self::assertSame(0, $bad->getStatus());
        self::assertSame('algorithm', $bad->getDetails()['field']);
    }

    public function testRegisteredClaims(): void
    {
        $jwks = ['keys' => [$this->okp('eu-v1')]];
        $now = time();
        // Expired 30 s ago: inside the 60 s leeway. 90 s ago: refused.
        self::assertSame('usr_eu_1', TokenVerifier::verifyToken($this->sign(self::claims(['exp' => $now - 30])), ['keys' => $jwks, 'multiApp' => true])->sub);
        self::expectInvalid(fn () => TokenVerifier::verifyToken($this->sign(self::claims(['exp' => $now - 90])), ['keys' => $jwks, 'multiApp' => true]), 'invalid_token', 'expired');
        self::expectInvalid(fn () => TokenVerifier::verifyToken($this->sign(self::claims(['nbf' => $now + 600])), ['keys' => $jwks, 'multiApp' => true]), 'invalid_token', 'not valid yet');
        self::assertSame('usr_eu_1', TokenVerifier::verifyToken($this->sign(self::claims(['nbf' => $now + 30])), ['keys' => $jwks, 'multiApp' => true])->sub);
        self::expectInvalid(fn () => TokenVerifier::verifyToken($this->sign(self::claims(['sub' => ''])), ['keys' => $jwks, 'multiApp' => true]), 'invalid_token', 'subject');
        $noExp = self::claims();
        unset($noExp['exp']);
        self::expectInvalid(fn () => TokenVerifier::verifyToken($this->sign($noExp), ['keys' => $jwks, 'multiApp' => true]), 'invalid_token', 'expiry');
    }

    public function testFirebaseKeyObjectsStillWork(): void
    {
        $keys = ['eu-v1' => new Key(base64_encode($this->keys['eu-v1']['pk']), 'EdDSA')];
        self::assertSame('usr_eu_1', TokenVerifier::verifyToken($this->sign(self::claims()), ['keys' => $keys, 'multiApp' => true])->sub);
    }

    public function testJwksCacheRefetchCooldownAndFetchFailures(): void
    {
        $handler = new MockHandler();
        $history = [];
        $stack = HandlerStack::create($handler);
        $stack->push(Middleware::history($history));
        $client = new Client(['handler' => $stack]);
        $options = ['jwksUrl' => self::JWKS_URL, 'httpClient' => $client, 'multiApp' => true];

        $handler->append(new Response(200, [], json_encode(['keys' => [$this->okp('eu-v1')]], JSON_THROW_ON_ERROR)));
        $handler->append(new Response(200, [], json_encode(['keys' => [$this->okp('eu-v1'), $this->okp('eu-v2')]], JSON_THROW_ON_ERROR)));

        self::assertSame('usr_eu_1', TokenVerifier::verifyToken($this->sign(self::claims()), $options)->sub);
        self::assertSame('usr_eu_1', TokenVerifier::verifyToken($this->sign(self::claims()), $options)->sub);
        self::assertCount(1, $history, 'the key set is cached');

        // A new kid right after a fetch: refused without another fetch (30 s cooldown).
        $v2 = $this->sign(self::claims(), ['alg' => 'EdDSA', 'kid' => 'eu-v2'], 'eu-v2');
        self::expectInvalid(fn () => TokenVerifier::verifyToken($v2, $options), 'invalid_token', 'Unknown key id');
        self::assertCount(1, $history);

        // After the cooldown the unknown kid fetches the set once more.
        TokenVerifier::ageCache(self::JWKS_URL, 31);
        self::assertSame('usr_eu_1', TokenVerifier::verifyToken($v2, $options)->sub);
        self::assertCount(2, $history);

        // A failing endpoint is jwks_fetch_failed, retryable on 5xx.
        TokenVerifier::clearCache();
        $handler->append(new Response(503, [], 'down'));
        $e = self::expectInvalid(fn () => TokenVerifier::verifyToken($v2, $options), 'jwks_fetch_failed');
        self::assertSame(503, $e->getStatus());
        self::assertTrue($e->isRetryable());
        $handler->append(new Response(200, [], 'not json'));
        self::expectInvalid(fn () => TokenVerifier::verifyToken($v2, $options), 'jwks_fetch_failed');
    }

    public function testRequireFreshAuth(): void
    {
        $now = time();
        $claims = static fn (array $extra): SessionClaims => SessionClaims::fromArray(self::claims($extra));

        TokenVerifier::requireFreshAuth($claims(['auth_time' => $now - 60]), ['maxAge' => 300]);
        $e = self::expectInvalid(fn () => TokenVerifier::requireFreshAuth($claims(['auth_time' => $now - 600]), ['maxAge' => 300]), 'step_up_required');
        self::assertSame(403, $e->getStatus());
        self::assertSame('password', $e->getDetails()['factor']);
        self::expectInvalid(fn () => TokenVerifier::requireFreshAuth($claims([]), ['maxAge' => 300]), 'step_up_required');

        $noMfa = self::expectInvalid(fn () => TokenVerifier::requireFreshAuth($claims(['auth_time' => $now]), ['mfa' => true]), 'step_up_required');
        self::assertSame('mfa', $noMfa->getDetails()['factor']);
        TokenVerifier::requireFreshAuth($claims(['auth_time' => $now, 'mfa' => true, 'mfa_time' => $now - 10]), ['mfa' => true, 'mfaMaxAge' => 60]);
        $stale = self::expectInvalid(
            fn () => TokenVerifier::requireFreshAuth($claims(['auth_time' => $now, 'mfa' => true, 'mfa_time' => $now - 600]), ['mfaMaxAge' => 60]),
            'step_up_required'
        );
        self::assertSame('mfa', $stale->getDetails()['factor']);
    }
}
