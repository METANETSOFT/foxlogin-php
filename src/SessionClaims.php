<?php

declare(strict_types=1);

namespace FoxLogin;

/** The decoded, verified claims of a Fox Login session token. */
final class SessionClaims
{
    public function __construct(
        public readonly string $iss,
        public readonly string $sub,
        public readonly string $rgn,
        public readonly string $app,
        public readonly string $sid,
        /** @var array<string, string> */
        public readonly array $labels,
        public readonly int $iat,
        public readonly int $exp
    ) {
    }

    /**
     * @param array<string, mixed> $data
     */
    public static function fromArray(array $data): self
    {
        return new self(
            (string) $data['iss'],
            (string) $data['sub'],
            (string) $data['rgn'],
            (string) $data['app'],
            (string) $data['sid'],
            is_array($data['labels'] ?? null) ? $data['labels'] : [],
            (int) $data['iat'],
            (int) $data['exp']
        );
    }
}
