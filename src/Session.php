<?php

declare(strict_types=1);

namespace FoxLogin;

final class Session
{
    public function __construct(
        public readonly User $user,
        public readonly TokenPair $tokens
    ) {
    }

    /**
     * @param array<string, mixed> $data
     */
    public static function fromArray(array $data): self
    {
        return new self(User::fromArray($data['user']), TokenPair::fromArray($data));
    }
}
