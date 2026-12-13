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
        /**
         * The user's email, when the application puts it in tokens (`token.email_claims`) and the
         * user has one; null for an account without an email.
         */
        public readonly ?string $email = null,
        /** Whether that email is verified, when sent. */
        public readonly ?bool $emailVerified = null,
        /**
         * The primary phone (E.164), when the application puts identifiers in tokens
         * (`token.identifier_claims`) and the user has one.
         */
        public readonly ?string $phoneNumber = null,
        /** Whether that phone is verified, when sent. */
        public readonly ?bool $phoneNumberVerified = null,
        /** The primary username, with `token.identifier_claims` and a username. */
        public readonly ?string $preferredUsername = null,
        /**
         * The open requirements of a restricted (requirements) token: `data_required`,
         * `mfa_setup_required`, `verification_required`. Empty on a full session token. A token
         * with requirements is never a signed-in user: `TokenVerifier::verifyToken()` refuses it
         * with `403 requirements_pending`.
         *
         * @var list<string>
         */
        public readonly array $req = [],
        /**
         * The application this token was issued for (fox-operations#3960), `aud` in the raw
         * token. Null on tokens signed before this claim existed; `audienceOrApp()` then falls
         * back to `$app`.
         */
        public readonly ?string $aud = null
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
            is_bool($data['email_verified'] ?? null) ? $data['email_verified'] : null,
            is_string($data['phone_number'] ?? null) ? $data['phone_number'] : null,
            is_bool($data['phone_number_verified'] ?? null) ? $data['phone_number_verified'] : null,
            is_string($data['preferred_username'] ?? null) ? $data['preferred_username'] : null,
            is_array($data['req'] ?? null)
                ? array_values(array_map('strval', array_filter($data['req'], 'is_string')))
                : [],
            is_string($data['aud'] ?? null) ? $data['aud'] : null
        );
    }

    /** Whether this is a restricted token of a sign-in that still has requirements (`req`). */
    public function hasRequirements(): bool
    {
        return $this->req !== [];
    }

    /** The audience to compare against `applicationId`: `aud`, or `app` for a token signed
     * before `aud` existed. */
    public function audienceOrApp(): ?string
    {
        return $this->aud ?? ($this->app !== '' ? $this->app : null);
    }
}
