<?php

declare(strict_types=1);

namespace FoxLogin;

/**
 * Every failed call throws this. `code` is stable and meant for programs; `getMessage()` is for
 * people.
 */
class FoxLoginError extends \RuntimeException
{
    /** 403: changing an identifier needs an authenticator app, a passkey or recovery codes (`details.factors`). */
    public const STRONG_FACTOR_REQUIRED = 'strong_factor_required';
    /** 410: the link was sent to a value the account no longer has (or the account is gone). */
    public const LINK_STALE = 'link_stale';
    /** 403: a restricted (requirements) token used where a full session is needed. */
    public const REQUIREMENTS_PENDING = 'requirements_pending';
    /** 409: the value belongs to another account. */
    public const IDENTIFIER_TAKEN = 'identifier_taken';
    /**
     * 409 (Management API, `updateUser`): identifiers are changed with the user identifier calls
     * (`addUserIdentifier()`, ...; no codes, no 2FA), not a user update.
     */
    public const IDENTIFIER_CHANGE_REQUIRED = 'identifier_change_required';
    /**
     * 409 (end user, `updateProfile`): email, phone and username change through the identifier
     * change flow with a strong second factor. `details`: `field` (`email`, `phone`,
     * `username`), `factors` (the strong factors the account has, e.g. `totp`, `passkey`,
     * `recovery_code`; empty: set one up first) and `steps` (`['factor', 'new_code']`).
     */
    public const IDENTIFIER_CHANGE_2FA_REQUIRED = 'identifier_change_2fa_required';
    /** 409: the user's last identifier cannot be removed. */
    public const LAST_IDENTIFIER = 'last_identifier';
    /** 409: the last identifier of a kind the application requires cannot be removed. */
    public const REQUIRED_IDENTIFIER = 'required_identifier';
    /** 423: the user's identifiers are frozen (a change is disputed). */
    public const IDENTIFIERS_FROZEN = 'identifiers_frozen';
    /** 400: users do not choose labels at sign-up; your backend sets them (`setLabels`). */
    public const LABELS_NOT_ALLOWED = 'labels_not_allowed';
    /** 403: the application does not offer guest accounts. */
    public const GUEST_DISABLED = 'guest_disabled';
    /** 400: no email, phone or username was given. */
    public const MISSING_IDENTIFIER = 'missing_identifier';
    /** 401: `VerifyOptions.applicationId` (or `multiApp`) was not given to `TokenVerifier::verifyToken()`. */
    public const MISSING_APPLICATION_ID = 'missing_application_id';
    /** 402: the organization's plan does not include this. */
    public const PLAN_LIMIT = 'plan_limit';
    /** 422: a custom field can be deleted only after it has been off for 30 days. */
    public const CUSTOM_FIELD_NOT_DELETABLE = 'custom_field_not_deletable';
    public const INVALID_EMAIL = 'invalid_email';
    public const INVALID_PHONE = 'invalid_phone';
    public const INVALID_USERNAME = 'invalid_username';

    private int $status;
    private string $errorCode;
    private bool $retryable;
    private ?int $retryAfter;
    private ?string $region;
    /** @var array<string, mixed> */
    private array $details;

    /**
     * @param array<string, mixed> $details
     */
    public function __construct(
        int $status,
        string $code,
        string $message,
        bool $retryable = false,
        ?int $retryAfter = null,
        ?string $region = null,
        array $details = []
    ) {
        parent::__construct($message);
        $this->status = $status;
        $this->errorCode = $code;
        $this->retryable = $retryable;
        $this->retryAfter = $retryAfter;
        $this->region = $region;
        $this->details = $details;
    }

    public function getStatus(): int
    {
        return $this->status;
    }

    public function getErrorCode(): string
    {
        return $this->errorCode;
    }

    /** Whether the error has this code (see the constants, e.g. `FoxLoginError::LINK_STALE`). */
    public function is(string $code): bool
    {
        return $this->errorCode === $code;
    }

    public function isRetryable(): bool
    {
        return $this->retryable;
    }

    public function getRetryAfter(): ?int
    {
        return $this->retryAfter;
    }

    public function getRegion(): ?string
    {
        return $this->region;
    }

    /**
     * @return array<string, mixed>
     */
    public function getDetails(): array
    {
        return $this->details;
    }
}
