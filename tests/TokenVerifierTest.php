<?php

declare(strict_types=1);

namespace FoxLogin\Tests;

use Firebase\JWT\JWT;
use FoxLogin\FoxLoginError;
use FoxLogin\TokenVerifier;
use PHPUnit\Framework\TestCase;

final class TokenVerifierTest extends TestCase
{
    private string $publicKey;
    private string $privateKey;
    private const KID = 'eu-v1';

    protected function setUp(): void
    {
        $keyPair = sodium_crypto_sign_keypair();
        $this->publicKey = sodium_crypto_sign_publickey($keyPair);
        $this->privateKey = sodium_crypto_sign_secretkey($keyPair);
        TokenVerifier::clearCache();
    }

    /**
     * @return array<string, mixed>
     */
    private function jwks(): array
    {
        return [
            'keys' => [[
                'kty' => 'OKP',
                'crv' => 'Ed25519',
                'kid' => self::KID,
                'alg' => 'EdDSA',
                'use' => 'sig',
                'x' => rtrim(strtr(base64_encode($this->publicKey), '+/', '-_'), '='),
            ]],
        ];
    }

    /**
     * @param array<string, mixed> $claims
     */
    private function sign(array $claims, string $alg = 'EdDSA', ?string $kid = self::KID): string
    {
        // firebase/php-jwt's sodium signer expects the key as a base64 string (it base64-decodes
        // the last non-empty line), not raw key bytes.
        return JWT::encode($claims, base64_encode($this->privateKey), $alg, $kid);
    }

    public function testAcceptsAGoodEdDsaToken(): void
    {
        $now = time();
        $token = $this->sign([
            'iss' => TokenVerifier::ISSUER,
            'sub' => 'usr_eu_1',
            'rgn' => 'EU',
            'app' => 'app_1',
            'sid' => 'ses_1',
            'labels' => [],
            'iat' => $now,
            'exp' => $now + 600,
        ]);

        $claims = TokenVerifier::verifyToken($token, ['keys' => $this->jwks(), 'multiApp' => true]);
        self::assertSame('usr_eu_1', $claims->sub);
        self::assertSame('EU', $claims->rgn);
    }

    public function testRejectsAWrongApplicationId(): void
    {
        $now = time();
        $token = $this->sign([
            'iss' => TokenVerifier::ISSUER,
            'sub' => 'usr_eu_1',
            'rgn' => 'EU',
            'app' => 'app_1',
            'sid' => 'ses_1',
            'labels' => [],
            'iat' => $now,
            'exp' => $now + 600,
        ]);

        try {
            TokenVerifier::verifyToken($token, ['keys' => $this->jwks(), 'applicationId' => 'app_other']);
            self::fail('Expected a FoxLoginError.');
        } catch (FoxLoginError $e) {
            self::assertSame('wrong_application', $e->getErrorCode());
        }
    }

    public function testRejectsAWrongIssuer(): void
    {
        $now = time();
        $token = $this->sign([
            'iss' => 'https://evil.example',
            'sub' => 'x',
            'rgn' => 'EU',
            'app' => 'app_1',
            'sid' => 'ses_1',
            'labels' => [],
            'iat' => $now,
            'exp' => $now + 600,
        ]);

        try {
            TokenVerifier::verifyToken($token, ['keys' => $this->jwks(), 'multiApp' => true]);
            self::fail('Expected a FoxLoginError.');
        } catch (FoxLoginError $e) {
            self::assertSame('invalid_token', $e->getErrorCode());
        }
    }

    public function testRejectsAlgNone(): void
    {
        $header = rtrim(strtr(base64_encode(json_encode(['alg' => 'none', 'kid' => self::KID])), '+/', '-_'), '=');
        $payload = rtrim(strtr(base64_encode(json_encode([
            'sub' => 'x',
            'iss' => TokenVerifier::ISSUER,
            'exp' => time() + 600,
        ])), '+/', '-_'), '=');
        $token = "{$header}.{$payload}.";

        try {
            TokenVerifier::verifyToken($token, ['keys' => $this->jwks()]);
            self::fail('Expected a FoxLoginError.');
        } catch (FoxLoginError $e) {
            self::assertSame('invalid_token', $e->getErrorCode());
        }
    }

    public function testRejectsHs256(): void
    {
        $token = JWT::encode([
            'iss' => TokenVerifier::ISSUER,
            'sub' => 'x',
            'exp' => time() + 600,
        ], 'a-shared-secret-at-least-32-bytes-long', 'HS256', self::KID);

        try {
            TokenVerifier::verifyToken($token, ['keys' => $this->jwks()]);
            self::fail('Expected a FoxLoginError.');
        } catch (FoxLoginError $e) {
            self::assertSame('invalid_token', $e->getErrorCode());
        }
    }
}
