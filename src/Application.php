<?php

declare(strict_types=1);

namespace FoxLogin;

final class Application
{
    public function __construct(
        public readonly string $id,
        public readonly string $name,
        public readonly string $region,
        public readonly bool $multiRegion,
        public readonly string $block,
        public readonly ?string $sector,
        /** @var array<int, string> */
        public readonly array $userCountries,
        /** @var array{mode: string, countries: array<int, string>} */
        public readonly array $countryRestriction,
        public readonly string $publishableKey,
        public readonly string $createdAt,
        /**
         * The algorithm the application signs its tokens with (`EdDSA` or `ML-DSA-44`); pass it
         * to `TokenVerifier::verifyToken()` as `algorithm`. `null` from older servers.
         */
        public readonly ?string $tokenAlg = null
    ) {
    }

    /**
     * @param array<string, mixed> $data
     */
    public static function fromArray(array $data): self
    {
        return new self(
            (string) $data['id'],
            (string) $data['name'],
            (string) $data['region'],
            (bool) ($data['multi_region'] ?? false),
            (string) ($data['block'] ?? ''),
            isset($data['sector']) ? (string) $data['sector'] : null,
            is_array($data['user_countries'] ?? null) ? $data['user_countries'] : [],
            is_array($data['country_restriction'] ?? null)
                ? $data['country_restriction']
                : ['mode' => 'all', 'countries' => []],
            (string) $data['publishable_key'],
            (string) $data['created_at'],
            is_string($data['token_alg'] ?? null) ? $data['token_alg'] : null
        );
    }
}
