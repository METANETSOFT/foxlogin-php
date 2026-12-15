<?php

declare(strict_types=1);

namespace FoxLogin\Laravel\Middleware;

use Illuminate\Contracts\Config\Repository;

/** @internal The `RequestAuth` options of the `foxlogin` config. */
final class AuthOptions
{
    /**
     * @return array<string, mixed>
     */
    public static function from(Repository $config): array
    {
        $c = (array) $config->get('foxlogin', []);
        $options = ['cookieName' => $c['cookie'] ?? 'foxlogin_token'];
        if (($c['application_id'] ?? null) !== null && $c['application_id'] !== '') {
            $options['applicationId'] = (string) $c['application_id'];
        }
        if (($c['multi_app'] ?? false) === true) {
            $options['multiApp'] = true;
        }
        if (($c['algorithm'] ?? null) !== null && $c['algorithm'] !== '') {
            $options['algorithm'] = (string) $c['algorithm'];
        }
        // Tests and special setups can pass any TokenVerifier option here (e.g. `keys`).
        return array_merge($options, (array) ($c['verify_options'] ?? []));
    }
}
