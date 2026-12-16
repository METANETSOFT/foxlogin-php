<?php

declare(strict_types=1);

namespace FoxLogin;

/** An invitation to join an application, as the management API returns it. */
final class Invitation
{
    public function __construct(
        public readonly string $id,
        public readonly string $region,
        public readonly string $email,
        public readonly string $country,
        public readonly ?string $name,
        /**
         * Each value is a string or a list of strings.
         *
         * @var array<string, string|list<string>>
         */
        public readonly array $labels,
        /** @var array<string, mixed> */
        public readonly array $profile,
        public readonly ?string $redirectUrl,
        public readonly ?string $inviterName,
        public readonly ?string $invitedBy,
        /** `pending`, `accepted`, `revoked` or `expired`. */
        public readonly string $status,
        public readonly string $createdAt,
        public readonly ?string $expiresAt,
        public readonly ?string $sentAt,
        public readonly int $sendCount,
        public readonly ?string $acceptedAt,
        public readonly ?string $revokedAt,
        /** The user created by accepting it, or null. */
        public readonly ?string $userId
    ) {
    }

    /**
     * @param array<string, mixed> $data
     */
    public static function fromArray(array $data): self
    {
        $str = static fn (string $k): ?string => is_string($data[$k] ?? null) ? $data[$k] : null;
        return new self(
            $str('id') ?? '',
            $str('region') ?? '',
            $str('email') ?? '',
            $str('country') ?? '',
            $str('name'),
            is_array($data['labels'] ?? null) ? $data['labels'] : [],
            is_array($data['profile'] ?? null) ? $data['profile'] : [],
            $str('redirect_url'),
            $str('inviter_name'),
            $str('invited_by'),
            $str('status') ?? '',
            $str('created_at') ?? '',
            $str('expires_at'),
            $str('sent_at'),
            (int) ($data['send_count'] ?? 0),
            $str('accepted_at'),
            $str('revoked_at'),
            $str('user_id')
        );
    }
}
