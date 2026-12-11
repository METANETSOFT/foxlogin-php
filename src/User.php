<?php

declare(strict_types=1);

namespace FoxLogin;

final class User
{
    public function __construct(
        public readonly string $id,
        public readonly string $region,
        public readonly string $email,
        public readonly bool $emailVerified,
        public readonly ?string $name,
        public readonly string $country,
        public readonly string $status,
        /**
         * Each value is a string or a list of strings.
         *
         * @var array<string, string|list<string>>
         */
        public readonly array $labels,
        public readonly string $createdAt,
        public readonly ?string $lastSignInAt,
        /**
         * Values of the application's user fields (username, phone, custom fields…).
         *
         * @var array<string, mixed>|null
         */
        public readonly ?array $profile = null
    ) {
    }

    /**
     * @param array<string, mixed> $data
     */
    public static function fromArray(array $data): self
    {
        return new self(
            (string) $data['id'],
            (string) $data['region'],
            (string) $data['email'],
            (bool) $data['email_verified'],
            isset($data['name']) ? (string) $data['name'] : null,
            (string) $data['country'],
            (string) $data['status'],
            is_array($data['labels'] ?? null) ? $data['labels'] : [],
            (string) $data['created_at'],
            isset($data['last_sign_in_at']) ? (string) $data['last_sign_in_at'] : null,
            is_array($data['profile'] ?? null) ? $data['profile'] : null
        );
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        $out = [
            'id' => $this->id,
            'region' => $this->region,
            'email' => $this->email,
            'email_verified' => $this->emailVerified,
            'name' => $this->name,
            'country' => $this->country,
            'status' => $this->status,
            'labels' => $this->labels,
            'created_at' => $this->createdAt,
            'last_sign_in_at' => $this->lastSignInAt,
        ];
        if ($this->profile !== null) {
            $out['profile'] = $this->profile;
        }
        return $out;
    }
}
