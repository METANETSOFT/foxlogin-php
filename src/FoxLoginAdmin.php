<?php

declare(strict_types=1);

namespace FoxLogin;

use FoxLogin\Http\JsonClient;
use GuzzleHttp\Client;
use GuzzleHttp\ClientInterface;

/** Management API client for your backend. */
final class FoxLoginAdmin
{
    private string $base;
    private string $key;
    private JsonClient $http;

    /**
     * @param array{apiKey: string, baseUrl?: string, httpClient?: ClientInterface} $options
     */
    public function __construct(array $options)
    {
        $apiKey = $options['apiKey'] ?? '';
        if (!is_string($apiKey) || !str_starts_with($apiKey, 'fk_')) {
            throw new FoxLoginError(0, 'invalid_api_key', 'Use a tenant API key (fk_live_...).');
        }
        $this->key = $apiKey;
        $this->base = rtrim($options['baseUrl'] ?? TokenVerifier::ISSUER, '/');
        $this->http = new JsonClient($options['httpClient'] ?? new Client());
    }

    /**
     * @param array<string, mixed>|null $body
     * @return array<string, mixed>|null
     */
    private function call(string $method, string $path, ?array $body = null): ?array
    {
        return $this->http->request(
            $method,
            $this->base . '/v1' . $path,
            ['Authorization' => 'Bearer ' . $this->key],
            $body
        );
    }

    /**
     * @param array{
     *   name: string,
     *   region: string,
     *   sector?: string,
     *   userCountries?: array<int, string>,
     *   countryRestriction?: array{mode: string, countries: array<int, string>}
     * } $input
     */
    public function createApplication(array $input): Application
    {
        $body = [
            'name' => $input['name'],
            'region' => $input['region'],
            'sector' => $input['sector'] ?? null,
            'user_countries' => $input['userCountries'] ?? [],
        ];
        if (isset($input['countryRestriction'])) {
            $body['country_restriction'] = $input['countryRestriction'];
        }
        return Application::fromArray($this->call('POST', '/applications', $body) ?? []);
    }

    /**
     * @return array<int, Application>
     */
    public function listApplications(): array
    {
        $data = $this->call('GET', '/applications') ?? [];
        $items = is_array($data['data'] ?? null) ? $data['data'] : [];
        return array_map(static fn (array $item): Application => Application::fromArray($item), $items);
    }

    public function getApplication(string $appId): Application
    {
        return Application::fromArray($this->call('GET', '/applications/' . rawurlencode($appId)) ?? []);
    }

    /**
     * @param array{
     *   email: string,
     *   country: string,
     *   name?: string,
     *   labels?: array<string, string>,
     *   password?: string,
     *   emailVerified?: bool
     * } $input
     */
    public function createUser(string $appId, array $input): User
    {
        $body = [
            'email' => $input['email'],
            'country' => $input['country'],
            'name' => $input['name'] ?? null,
            'labels' => $input['labels'] ?? [],
            'password' => $input['password'] ?? null,
            'email_verified' => $input['emailVerified'] ?? false,
        ];
        return User::fromArray($this->call('POST', '/applications/' . rawurlencode($appId) . '/users', $body) ?? []);
    }

    public function getUser(string $appId, string $userId): User
    {
        $path = '/applications/' . rawurlencode($appId) . '/users/' . rawurlencode($userId);
        return User::fromArray($this->call('GET', $path) ?? []);
    }
}
