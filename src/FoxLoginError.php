<?php

declare(strict_types=1);

namespace FoxLogin;

/**
 * Every failed call throws this. `code` is stable and meant for programs; `getMessage()` is for
 * people.
 */
class FoxLoginError extends \RuntimeException
{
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
