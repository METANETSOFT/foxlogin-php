<?php

declare(strict_types=1);

namespace FoxLogin;

/**
 * Format checks to run before anything is sent. The API applies the same rules (and decides),
 * so these only give users a faster, clearer error.
 *
 * ```php
 * use FoxLogin\Validate;
 *
 * Validate::isValidEmail('ayse@anka.com.tr');     // true
 * Validate::normalizePhone('+90 532 123 45 67');  // '+905321234567'
 * ```
 */
final class Validate
{
    private function __construct()
    {
    }

    /**
     * Checks that `$email` looks like an email address: one `@`, something before it, a domain
     * with a dot after it, no spaces, at most 254 characters (64 before the `@`). Surrounding
     * whitespace is ignored. It does not prove the address exists: Fox Login sends a 6-digit
     * code for that.
     *
     * ```php
     * Validate::isValidEmail('ayse@anka.com.tr'); // true
     * Validate::isValidEmail('ayse@anka');        // false: no dot in the domain
     * Validate::isValidEmail('a@b..co');          // false: ".." in the domain
     * ```
     */
    public static function isValidEmail(string $email): bool
    {
        $e = trim($email);
        $chars = preg_split('//u', $e, -1, PREG_SPLIT_NO_EMPTY);
        if ($chars === false || count($chars) > 254) {
            return false;
        }
        $at = -1;
        foreach ($chars as $i => $c) {
            if ($c === '@') {
                $at = $i;
            }
        }
        if ($at < 1 || $at > 64) {
            return false;
        }
        if (preg_match('/^[^\s@]+@[^\s@.][^\s@]*\.[^\s@.]+$/u', $e) !== 1) {
            return false;
        }
        return !str_contains(implode('', array_slice($chars, $at)), '..');
    }

    /**
     * Normalises a phone number to the international (E.164) form Fox Login stores: spaces,
     * dashes and brackets are removed. The number must start with `+` and the country code
     * (`+90` Türkiye, `+49` Germany, `+1` USA…) followed by 7 to 15 digits in total. Returns
     * `null` when it can't be one.
     *
     * ```php
     * Validate::normalizePhone('+90 (532) 123-45-67'); // '+905321234567'
     * Validate::normalizePhone('0532 123 45 67');      // null: the country code is missing
     * ```
     */
    public static function normalizePhone(string $phone): ?string
    {
        $p = preg_replace('/[\s\-()]/u', '', trim($phone));
        if (!is_string($p)) {
            return null;
        }
        return preg_match('/^\+[1-9]\d{6,14}$/', $p) === 1 ? $p : null;
    }

    /**
     * True when `$phone` has a `+`, a country code and 7 to 15 digits, i.e. when
     * {@see Validate::normalizePhone()} accepts it.
     *
     * ```php
     * Validate::isValidPhone('+1 415 555 2671'); // true
     * Validate::isValidPhone('05321234567');     // false: needs + and the country code
     * ```
     */
    public static function isValidPhone(string $phone): bool
    {
        return self::normalizePhone($phone) !== null;
    }

    /**
     * Usernames: 3 to 32 characters, letters, digits, `_`, `.` and `-`, no `@` (so a username
     * never looks like an email). Surrounding whitespace is ignored. Unique in the application,
     * ignoring case: check with {@see FoxLogin::checkAvailability()}.
     *
     * ```php
     * Validate::isValidUsername('ece_k'); // true
     * Validate::isValidUsername('ec');    // false: too short
     * Validate::isValidUsername('a@b');   // false: "@" is not allowed
     * ```
     */
    public static function isValidUsername(string $username): bool
    {
        return preg_match('/^[A-Za-z0-9_.-]{3,32}$/', trim($username)) === 1;
    }
}
