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
        /**
         * Each value is a string or a list of strings.
         *
         * @var array<string, string|list<string>>
         */
        public readonly array $labels,
        public readonly int $iat,
        public readonly int $exp,
        /**
         * How the user signed in (`pwd`, `otp`, `sms`, `google`, `passkey`, `totp`, `recovery`,
         * `mfa`); empty when the token does not say.
         *
         * @var list<string>
         */
        public readonly array $amr = [],
        /** When the user last proved who they are (Unix seconds; moved by a step-up), or null. */
        public readonly ?int $authTime = null,
        /** Whether the session passed a second factor (missing = false). */
        public readonly bool $mfa = false,
        /** When the second factor was last passed (Unix seconds), or null. */
        public readonly ?int $mfaTime = null,
        /** The user's email, when the application puts it in tokens (`token.email_claims`). */
        public readonly ?string $email = null,
        /** Whether that email is verified, when sent. */
        public readonly ?bool $emailVerified = null
    ) {
    }

    /**
     * @param array<string, mixed> $data
     */
    public static function fromArray(array $data): self
    {
        $amr = is_array($data['amr'] ?? null)
            ? array_values(array_map('strval', array_filter($data['amr'], 'is_string')))
            : [];
        return new self(
            (string) ($data['iss'] ?? ''),
            (string) ($data['sub'] ?? ''),
            (string) ($data['rgn'] ?? ''),
            (string) ($data['app'] ?? ''),
            (string) ($data['sid'] ?? ''),
            is_array($data['labels'] ?? null) ? $data['labels'] : [],
            (int) ($data['iat'] ?? 0),
            (int) ($data['exp'] ?? 0),
            $amr,
            is_int($data['auth_time'] ?? null) ? $data['auth_time'] : null,
            ($data['mfa'] ?? false) === true,
            is_int($data['mfa_time'] ?? null) ? $data['mfa_time'] : null,
            is_string($data['email'] ?? null) ? $data['email'] : null,
            is_bool($data['email_verified'] ?? null) ? $data['email_verified'] : null
        );
    }
}
