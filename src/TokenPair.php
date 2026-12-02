<?php

declare(strict_types=1);

namespace FoxLogin;

final class TokenPair
{
    public function __construct(
        public readonly string $sessionId,
        public readonly string $accessToken,
        public readonly string $refreshToken,
        public readonly string $tokenType,
        public readonly int $expiresIn
    ) {
    }

    /**
     * @param array<string, mixed> $data
     */
    public static function fromArray(array $data): self
    {
        return new self(
            (string) $data['session_id'],
            (string) $data['access_token'],
            (string) $data['refresh_token'],
            (string) ($data['token_type'] ?? 'Bearer'),
            (int) $data['expires_in']
        );
    }
}
