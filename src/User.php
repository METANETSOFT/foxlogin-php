<?php

declare(strict_types=1);

namespace FoxLogin;

final class User
{
    public function __construct(
        public readonly string $id,
        public readonly string $region,
        /** The primary email; null for an account that signs in with a phone or a username only. */
        public readonly ?string $email,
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
        public readonly ?array $profile = null,
        /** The primary phone number (E.164), or null. */
        public readonly ?string $phone = null,
        /** Whether that phone number is verified (false without one). */
        public readonly bool $phoneVerified = false,
        /** The primary username, or null (guests get `guest-xxxxx`). */
        public readonly ?string $username = null,
        /**
         * Every identifier of the user, when the server sends them (the Management API does;
         * older servers do not: null).
         *
         * @var list<Identifier>|null
         */
        public readonly ?array $identifiers = null,
        /**
         * Whether the user's identifiers are frozen (a change is disputed), when the server says;
         * null otherwise.
         */
        public readonly ?bool $frozen = null,
        /**
         * The pending identifier change (Management API), as the server sends it; null when none.
         *
         * @var array<string, mixed>|null
         */
        public readonly ?array $identifierChange = null
    ) {
    }

    /**
     * @param array<string, mixed> $data
     */
    public static function fromArray(array $data): self
    {
        return new self(
            (string) $data['id'],
            (string) ($data['region'] ?? ''),
            is_string($data['email'] ?? null) ? $data['email'] : null,
            ($data['email_verified'] ?? false) === true,
            isset($data['name']) ? (string) $data['name'] : null,
            (string) ($data['country'] ?? ''),
            (string) ($data['status'] ?? 'active'),
            is_array($data['labels'] ?? null) ? $data['labels'] : [],
            (string) ($data['created_at'] ?? ''),
            isset($data['last_sign_in_at']) ? (string) $data['last_sign_in_at'] : null,
            is_array($data['profile'] ?? null) ? $data['profile'] : null,
            is_string($data['phone'] ?? null) ? $data['phone'] : null,
            ($data['phone_verified'] ?? false) === true,
            is_string($data['username'] ?? null) ? $data['username'] : null,
            is_array($data['identifiers'] ?? null) ? Identifier::listFrom($data['identifiers']) : null,
            is_bool($data['frozen'] ?? null) ? $data['frozen'] : null,
            is_array($data['identifier_change'] ?? null) ? $data['identifier_change'] : null
        );
    }

    /**
     * Something to call the user by: the email, else the phone, else the username, else the id.
     */
    public function displayIdentifier(): string
    {
        return $this->email ?? $this->phone ?? $this->username ?? $this->id;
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
            'phone' => $this->phone,
            'phone_verified' => $this->phoneVerified,
            'username' => $this->username,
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
        if ($this->identifiers !== null) {
            $out['identifiers'] = array_map(static fn (Identifier $i): array => $i->toArray(), $this->identifiers);
        }
        if ($this->frozen !== null) {
            $out['frozen'] = $this->frozen;
        }
        if ($this->identifierChange !== null) {
            $out['identifier_change'] = $this->identifierChange;
        }
        return $out;
    }
}
