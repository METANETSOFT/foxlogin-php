<?php

declare(strict_types=1);

namespace FoxLogin;

/**
 * One sign-in identifier of a user: an email, a phone number (E.164) or a username. A user may
 * have several; one of each kind is `primary` (the copy on `User::$email`, `$phone`,
 * `$username`).
 */
final class Identifier
{
    public const EMAIL = 'email';
    public const PHONE = 'phone';
    public const USERNAME = 'username';

    public function __construct(
        public readonly string $id,
        /** `email`, `phone` or `username`. */
        public readonly string $kind,
        public readonly string $value,
        /** Whether the value is verified (a username always is). */
        public readonly bool $verified,
        public readonly ?string $verifiedAt,
        public readonly bool $primary,
        /** `user`, `owner`, `social`, `import` or `guest`. */
        public readonly string $source,
        /**
         * `active`, `pending` (an unverified value given at sign-up, held for 24 hours) or
         * `quarantined` (a value the user changed away from, held for a while).
         */
        public readonly string $state,
        public readonly ?string $createdAt = null
    ) {
    }

    /**
     * @param array<string, mixed> $data
     */
    public static function fromArray(array $data): self
    {
        return new self(
            (string) ($data['id'] ?? ''),
            (string) ($data['kind'] ?? ''),
            (string) ($data['value'] ?? ''),
            ($data['verified'] ?? false) === true,
            is_string($data['verified_at'] ?? null) ? $data['verified_at'] : null,
            ($data['primary'] ?? false) === true,
            (string) ($data['source'] ?? 'user'),
            (string) ($data['state'] ?? 'active'),
            is_string($data['created_at'] ?? null) ? $data['created_at'] : null
        );
    }

    /**
     * A list of identifiers from the API (`identifiers`); non-objects are skipped.
     *
     * @return list<self>
     */
    public static function listFrom(mixed $data): array
    {
        if (!is_array($data)) {
            return [];
        }
        $out = [];
        foreach ($data as $item) {
            if (is_array($item)) {
                $out[] = self::fromArray($item);
            }
        }
        return $out;
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        return [
            'id' => $this->id,
            'kind' => $this->kind,
            'value' => $this->value,
            'verified' => $this->verified,
            'verified_at' => $this->verifiedAt,
            'primary' => $this->primary,
            'source' => $this->source,
            'state' => $this->state,
            'created_at' => $this->createdAt,
        ];
    }
}
