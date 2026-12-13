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
         * @var array{password: bool, email_code: bool, magic_link?: bool, username?: bool}
         */
        public readonly array $signIn,
        /**
         * `google`, and since 0.10 `microsoft`, `github`, `apple` (each `['enabled' => bool]`).
         *
         * @var array<string, array{enabled: bool}>
         */
        public readonly array $providers,
        /**
         * Built-in fields keyed by name (`mode` is `off`, `optional` or `required`) and custom
         * fields (`key`, `label`, `type`, `mode`, `editable`, `options?`).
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
        public readonly ?array $passkeys = null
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
                : null
        );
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
            return (string) $this->userFields['fields'][$key]['mode'];
        }
        foreach ($this->userFields['custom'] as $field) {
            if (($field['key'] ?? null) === $key) {
                return (string) ($field['mode'] ?? 'off');
            }
        }
        return 'off';
    }
}
