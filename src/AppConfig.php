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
        /** @var array{password: bool, email_code: bool} */
        public readonly array $signIn,
        /** @var array{google: array{enabled: bool}} */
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
        public readonly ?array $regions = null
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
                : null
        );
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
