<?php

declare(strict_types=1);

namespace FoxLogin\Tests;

use FoxLogin\FoxLoginError;
use FoxLogin\TokenVerifier;
use PHPUnit\Framework\TestCase;

/**
 * fox-operations#3960 regression test: every application in a region signs session tokens with
 * the same region key, so a valid signature alone never says which application issued a token.
 * An attacker who signs up for their own free application, sets labels like `role: admin` or a
 * victim's email, and sends their own validly-signed token to a customer backend that forgot to
 * check the application must be rejected by default, not silently accepted because the
 * signature checks out.
 */
final class MandatoryAudienceTest extends TestCase
{
    private const KID = 'eu-v1';

    protected function setUp(): void
    {
        TokenVerifier::clearCache();
    }

    /**
     * @return array<string, mixed>
     */
    private function jwks(string $publicKey): array
    {
        return [
            'keys' => [[
                'kty' => 'OKP',
                'crv' => 'Ed25519',
                'kid' => self::KID,
                'alg' => 'EdDSA',
                'use' => 'sig',
                'x' => rtrim(strtr(base64_encode($publicKey), '+/', '-_'), '='),
            ]],
        ];
    }

    private function sign(string $privateKey, ?string $aud, string $legacyApp, array $labels = ['role' => 'admin']): string
    {
        $now = time();
        $claims = [
            'iss' => TokenVerifier::ISSUER,
            'sub' => 'usr_attacker',
            'rgn' => 'EU',
            'app' => $legacyApp,
            'sid' => 'ses_attacker',
            'labels' => $labels,
            'iat' => $now,
            'exp' => $now + 600,
        ];
        if ($aud !== null) {
            $claims['aud'] = $aud;
        }
        $header = rtrim(strtr(base64_encode(json_encode(['alg' => 'EdDSA', 'kid' => self::KID], JSON_THROW_ON_ERROR)), '+/', '-_'), '=');
        $payload = rtrim(strtr(base64_encode(json_encode($claims, JSON_THROW_ON_ERROR)), '+/', '-_'), '=');
        $input = "{$header}.{$payload}";
        $signature = rtrim(strtr(base64_encode(sodium_crypto_sign_detached($input, $privateKey)), '+/', '-_'), '=');
        return "{$input}.{$signature}";
    }

    public function testVerifyRequiresApplicationIdByDefaultAndRejectsCrossTenantTokens(): void
    {
        $keyPair = sodium_crypto_sign_keypair();
        $publicKey = sodium_crypto_sign_publickey($keyPair);
        $privateKey = sodium_crypto_sign_secretkey($keyPair);
        $jwks = $this->jwks($publicKey);

        // Attacker signs their own app's token for their own free app ("app_attacker"), with
        // spoofed admin labels. It is validly signed by the shared region key.
        $attackerToken = $this->sign($privateKey, 'app_attacker', 'app_attacker');

        // 1. A customer backend that forgot to pass applicationId (the pre-fix default
        // behavior that caused #3960) must now be rejected outright, not silently accepted.
        try {
            TokenVerifier::verifyToken($attackerToken, ['keys' => $jwks]);
            self::fail('Expected a FoxLoginError.');
        } catch (FoxLoginError $e) {
            self::assertSame('missing_application_id', $e->getErrorCode());
            self::assertSame(401, $e->getStatus());
        }

        // 2. A victim backend that does pass its own applicationId ("app_victim") must reject
        // the attacker's token for a different application: the actual cross-tenant takeover.
        try {
            TokenVerifier::verifyToken($attackerToken, ['keys' => $jwks, 'applicationId' => 'app_victim']);
            self::fail('Expected a FoxLoginError.');
        } catch (FoxLoginError $e) {
            self::assertSame('wrong_application', $e->getErrorCode());
        }

        // 3. The same attacker, verifying against their own application id, succeeds: the
        // check is about cross-tenant separation, not about rejecting every token.
        $ok = TokenVerifier::verifyToken($attackerToken, ['keys' => $jwks, 'applicationId' => 'app_attacker']);
        self::assertSame('usr_attacker', $ok->sub);

        // 4. A backend that deliberately serves more than one of its own applications may opt
        // out explicitly with multiApp: true and check the audience itself.
        $multi = TokenVerifier::verifyToken($attackerToken, ['keys' => $jwks, 'multiApp' => true]);
        self::assertSame('usr_attacker', $multi->sub);

        // 5. Backward compatibility: a token signed before the aud claim existed (legacy "app"
        // only, no "aud") still falls back to applicationId/app for the comparison.
        $legacyToken = $this->sign($privateKey, null, 'app_legacy', []);
        $legacyOk = TokenVerifier::verifyToken($legacyToken, ['keys' => $jwks, 'applicationId' => 'app_legacy']);
        self::assertSame('usr_attacker', $legacyOk->sub);
        try {
            TokenVerifier::verifyToken($legacyToken, ['keys' => $jwks, 'applicationId' => 'app_victim']);
            self::fail('Expected a FoxLoginError.');
        } catch (FoxLoginError $e) {
            self::assertSame('wrong_application', $e->getErrorCode());
        }
    }
}
