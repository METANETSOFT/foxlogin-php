<?php

declare(strict_types=1);

namespace FoxLogin\Frontend;

use FoxLogin\FoxLoginError;
use FoxLogin\Validate;

/**
 * @internal Small helpers shared by the frontend core and its feature units; not part of the
 * public API.
 */
final class Support
{
    private function __construct()
    {
    }

    public static function invalidPhone(): FoxLoginError
    {
        return new FoxLoginError(
            0,
            'invalid_field',
            'phone: an international number such as +905321234567.',
            false,
            null,
            null,
            ['field' => 'phone']
        );
    }

    /**
     * @param array<string, mixed>|null $result
     * @return array{status: string}
     */
    public static function status(?array $result, string $default): array
    {
        return ['status' => is_string($result['status'] ?? null) ? $result['status'] : $default];
    }

    /**
     * @param array<string, mixed>|null $profile
     */
    public static function checkProfilePhone(?array $profile): void
    {
        $phone = $profile['phone'] ?? null;
        if (is_string($phone) && trim($phone) !== '' && Validate::normalizePhone($phone) === null) {
            throw self::invalidPhone();
        }
    }}
