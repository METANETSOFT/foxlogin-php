<?php

declare(strict_types=1);

namespace FoxLogin\Tests;

final class Fixtures
{
    /**
     * @return array<string, mixed>
     */
    public static function user(): array
    {
        return [
            'id' => 'usr_eu_1',
            'region' => 'EU',
            'email' => 'a@b.com',
            'email_verified' => true,
            'name' => null,
            'country' => 'DE',
            'status' => 'active',
            'labels' => [],
            'created_at' => '2026-12-02T00:00:00Z',
            'last_sign_in_at' => null,
        ];
    }

    /**
     * @return array<string, mixed>
     */
    public static function pair(int $n, int $expiresIn = 600): array
    {
        return [
            'session_id' => 'ses_1',
            'access_token' => "at{$n}",
            'refresh_token' => "rt{$n}",
            'token_type' => 'Bearer',
            'expires_in' => $expiresIn,
        ];
    }

    /**
     * @return array<string, mixed>
     */
    public static function session(int $n, int $expiresIn = 600): array
    {
        return array_merge(['user' => self::user()], self::pair($n, $expiresIn));
    }
}
