<?php

declare(strict_types=1);

namespace FoxLogin;

/**
 * Public configuration of an application (`GET /v1/client/app`): which sign-in methods are on,
 * the providers, and the user fields the sign-up form should show.
 */
final class AppConfig
{
    public function __construct(
        public readonly string $id,
        public readonly string $name,
        public readonly string $region,
        /**
         * Which sign-in methods are on. `username` (since 0.11): the password form also takes
         * the username; missing from older servers (= off).
         *
         * @var array{password: bool, email_code: bool, magic_link?: bool, username?: bool, sms?: bool}
         */
        public readonly array $signIn,
        /**
         * `google`, and since 0.10 `microsoft`, `github`, `apple` (each `['enabled' => bool]`).
         *
         * @var array<string, array{enabled: bool}>
         */
        public readonly array $providers,
        /**
         * Built-in fields keyed by name (`mode` is `off`, `optional` or `required`; `on` from
         * older settings reads as `optional`), `email` among them, and custom fields (`key`,
         * `label`, `type`, `mode`, `editable`, `options?`, `off_since?`: when the field was
         * turned off, RFC 3339, or null).
         *
         * @var array{fields: array<string, array{mode: string, editable: bool}>, custom: array<int, array<string, mixed>>}
         */
        public readonly array $userFields,
        /** @var array{mode: string, countries: array<int, string>} */
        public readonly array $countryRestriction,
        /**
         * Users live in their country's region: the host of each region (`hosts`, e.g.
         * `['EU' => 'https://eu.auth.foxlogin.app', 'TR' => 'https://tr.auth.foxlogin.app']`),
         * the country -> region map (`countries`, e.g. `['TR' => 'TR']`) and the region of every
         * other country (`default`). `null` when the server does not send it.
         *
         * @var array{hosts: array<string, string>, countries: array<string, string>, default: string}|null
         */
        public readonly ?array $regions = null,
        /**
         * How people join: `['mode' => 'public']`, or `invitation_only` (hide the sign-up form;
         * people join with `FoxLogin::acceptInvitation()`). `null` from older servers.
         *
         * @var array{mode: string}|null
         */
        public readonly ?array $signUp = null,
        /**
         * How a password reset works: `['method' => 'code']`, or `link` (the email links to your
         * page with a `prt_…` token). `null` from older servers.
         *
         * @var array{method: string}|null
         */
        public readonly ?array $passwordReset = null,
        /**
         * Whether passkeys are on, and the WebAuthn relying party id. `null` from older servers.
         *
         * @var array{enabled: bool, rp_id: ?string}|null
         */
        public readonly ?array $passkeys = null,
        /**
         * Which identifiers sign-up takes and the sign-in box accepts: `email`, `phone` and
         * `username` (each `off`, `optional` or `required`), `guest` (guest accounts on) and
         * `default_calling_code` (digits such as `90`, which turns a national number typed in the
         * sign-in box into `+90…`; null when unset). `null` from older servers (email only).
         *
         * @var array{email: string, phone: string, username: string, guest: bool, default_calling_code: ?string}|null
         */
        public readonly ?array $identifiers = null
    ) {
    }

    /**
     * @param array<string, mixed> $data
     */
    public static function fromArray(array $data): self
    {
        $fields = is_array($data['user_fields'] ?? null) ? $data['user_fields'] : [];
        return new self(
            (string) ($data['id'] ?? ''),
            (string) ($data['name'] ?? ''),
            (string) ($data['region'] ?? ''),
            is_array($data['sign_in'] ?? null) ? $data['sign_in'] : ['password' => true, 'email_code' => false],
            is_array($data['providers'] ?? null) ? $data['providers'] : ['google' => ['enabled' => false]],
            [
                'fields' => is_array($fields['fields'] ?? null) ? $fields['fields'] : [],
                'custom' => is_array($fields['custom'] ?? null) ? $fields['custom'] : [],
            ],
            is_array($data['country_restriction'] ?? null)
                ? $data['country_restriction']
                : ['mode' => 'all', 'countries' => []],
            is_array($data['regions'] ?? null)
                ? [
                    'hosts' => is_array($data['regions']['hosts'] ?? null) ? $data['regions']['hosts'] : [],
                    'countries' => is_array($data['regions']['countries'] ?? null) ? $data['regions']['countries'] : [],
                    'default' => (string) ($data['regions']['default'] ?? 'EU'),
                ]
                : null,
            is_array($data['sign_up'] ?? null) ? ['mode' => (string) ($data['sign_up']['mode'] ?? 'public')] : null,
            is_array($data['password_reset'] ?? null) ? ['method' => (string) ($data['password_reset']['method'] ?? 'code')] : null,
            is_array($data['passkeys'] ?? null)
                ? [
                    'enabled' => ($data['passkeys']['enabled'] ?? false) === true,
                    'rp_id' => is_string($data['passkeys']['rp_id'] ?? null) ? $data['passkeys']['rp_id'] : null,
                ]
                : null,
            is_array($data['identifiers'] ?? null)
                ? [
                    'email' => self::mode($data['identifiers']['email'] ?? 'required'),
                    'phone' => self::mode($data['identifiers']['phone'] ?? 'off'),
                    'username' => self::mode($data['identifiers']['username'] ?? 'off'),
                    'guest' => ($data['identifiers']['guest'] ?? false) === true,
                    'default_calling_code' => is_string($data['identifiers']['default_calling_code'] ?? null)
                        && $data['identifiers']['default_calling_code'] !== ''
                        ? $data['identifiers']['default_calling_code'] : null,
                ]
                : null
        );
    }

    /** `on` (older settings) reads as `optional`; anything unknown as `off`. */
    private static function mode(mixed $mode): string
    {
        return match ($mode) {
            'required' => 'required',
            'optional', 'on' => 'optional',
            default => 'off',
        };
    }

    /**
     * `off`, `optional` or `required` for an identifier kind (`email`, `phone`, `username`).
     * Without `identifiers` (older servers): email `required`, a username only where
     * `sign_in.username` is on, phone `off`.
     */
    public function identifierMode(string $kind): string
    {
        if ($this->identifiers !== null) {
            return $this->identifiers[$kind] ?? 'off';
        }
        return match ($kind) {
            'email' => 'required',
            'username' => $this->usernameSignIn() ? $this->fieldMode('username') : 'off',
            default => 'off',
        };
    }

    /** Whether the application offers guest accounts (`FoxLogin::signUpAsGuest()`). */
    public function guestEnabled(): bool
    {
        return ($this->identifiers['guest'] ?? false) === true;
    }

    /** The calling code the sign-in box adds to a national number (e.g. `90`), or null. */
    public function defaultCallingCode(): ?string
    {
        return $this->identifiers['default_calling_code'] ?? null;
    }

    /**
     * When a custom field was turned off (RFC 3339), or null (on, unknown, or an older server).
     * A custom field can be deleted only 30 days after that (`422 custom_field_not_deletable`).
     */
    public function customFieldOffSince(string $key): ?string
    {
        foreach ($this->userFields['custom'] as $field) {
            if (($field['key'] ?? null) === $key) {
                return is_string($field['off_since'] ?? null) ? $field['off_since'] : null;
            }
        }
        return null;
    }

    /** Whether users may sign in with their username in place of the email (`sign_in.username`). */
    public function usernameSignIn(): bool
    {
        return ($this->signIn['username'] ?? false) === true;
    }

    /** `off`, `optional` or `required` for a built-in or custom field; `off` when unknown. */
    public function fieldMode(string $key): string
    {
        if (isset($this->userFields['fields'][$key]['mode'])) {
            return self::mode($this->userFields['fields'][$key]['mode']);
        }
        foreach ($this->userFields['custom'] as $field) {
            if (($field['key'] ?? null) === $key) {
                return self::mode($field['mode'] ?? 'off');
            }
        }
        return 'off';
    }
}
