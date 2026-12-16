<?php

declare(strict_types=1);

namespace FoxLogin\Tests;

use FoxLogin\TokenVerifier;

/** Signs EdDSA session tokens with a fresh key pair, and the JWKS to verify them offline. */
final class TestTokens
{
    public const KID = 'eu-v1';
    public const APP = 'app_1';

    private string $privateKey;
    private string $publicKey;

    public function __construct()
    {
        $keyPair = sodium_crypto_sign_keypair();
        $this->publicKey = sodium_crypto_sign_publickey($keyPair);
        $this->privateKey = sodium_crypto_sign_secretkey($keyPair);
    }

    /**
     * @return array<string, mixed>
     */
    public function jwks(): array
    {
        return ['keys' => [[
            'kty' => 'OKP', 'crv' => 'Ed25519', 'kid' => self::KID, 'alg' => 'EdDSA', 'use' => 'sig',
            'x' => self::b64($this->publicKey),
        ]]];
    }

    /** The verify options of these tokens. @return array<string, mixed> */
    public function options(): array
    {
        return ['keys' => $this->jwks(), 'applicationId' => self::APP];
    }

    /**
     * @param array<string, mixed> $extra claims to add or replace (`labels`, `req`, `auth_time`, `app`, …)
     */
    public function sign(array $extra = []): string
    {
        $now = time();
        $claims = array_merge([
            'iss' => TokenVerifier::ISSUER, 'sub' => 'usr_eu_1', 'rgn' => 'EU', 'app' => self::APP,
            'aud' => self::APP, 'sid' => 'ses_1', 'labels' => new \stdClass(), 'iat' => $now, 'exp' => $now + 600,
        ], $extra);
        $input = self::b64(json_encode(['alg' => 'EdDSA', 'kid' => self::KID], JSON_THROW_ON_ERROR))
            . '.' . self::b64(json_encode($claims, JSON_THROW_ON_ERROR));
        return $input . '.' . self::b64(sodium_crypto_sign_detached($input, $this->privateKey));
    }

    private static function b64(string $s): string
    {
        return rtrim(strtr(base64_encode($s), '+/', '-_'), '=');
    }
}
