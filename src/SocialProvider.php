<?php

declare(strict_types=1);

namespace FoxLogin;

/**
 * A social sign-in provider of an application (`google`, `microsoft`, `github`, `apple`), as the
 * management API returns it. Secrets are never returned: `secretSet` says whether one is stored.
 */
final class SocialProvider
{
    public function __construct(
        public readonly string $provider,
        public readonly bool $enabled,
        /** `platform` (Fox Login's own app; Google only) or `custom` (the application's own client). */
        public readonly string $mode,
        public readonly ?string $clientId,
        public readonly bool $secretSet,
        public readonly ?string $teamId,
        public readonly ?string $keyId,
        public readonly ?string $status,
        /** The redirect URL to register at the provider. */
        public readonly ?string $redirectUrl,
        public readonly ?string $shownName
    ) {
    }

    /**
     * @param array<string, mixed> $data
     */
    public static function fromArray(array $data): self
    {
        $str = static fn (string $k): ?string => is_string($data[$k] ?? null) ? $data[$k] : null;
        return new self(
            $str('provider') ?? '',
            ($data['enabled'] ?? false) === true,
            $str('mode') ?? '',
            $str('client_id'),
            ($data['secret_set'] ?? false) === true,
            $str('team_id'),
            $str('key_id'),
            $str('status'),
            $str('redirect_url'),
            $str('shown_name')
        );
    }
}
