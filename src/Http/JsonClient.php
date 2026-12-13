<?php

declare(strict_types=1);

namespace FoxLogin\Http;

use FoxLogin\FoxLoginError;
use GuzzleHttp\ClientInterface;
use GuzzleHttp\Exception\GuzzleException;
use GuzzleHttp\Exception\RequestException;

/**
 * JSON request helper shared by the client and the management API. Wraps any Guzzle
 * `ClientInterface` so tests can inject a `MockHandler`-backed client.
 */
final class JsonClient
{
    private ClientInterface $http;
    /** @var (\Closure(string, string): array{0: string, 1: string})|null */
    private ?\Closure $route;

    /**
     * @param (\Closure(string, string): array{0: string, 1: string})|null $route maps a typed
     *   method's (method, URL) to where the discovery document sends it
     */
    public function __construct(ClientInterface $http, ?\Closure $route = null)
    {
        $this->http = $http;
        $this->route = $route;
    }

    public function guzzle(): ClientInterface
    {
        return $this->http;
    }

    /**
     * @param array<string, string> $headers
     * @param array<string, mixed>|\stdClass|null $body `stdClass` sends an empty JSON object
     * @param bool $typed false for a URL already taken from the discovery document
     * @return array<string, mixed>|null
     */
    public function request(string $method, string $url, array $headers, array|\stdClass|null $body = null, bool $typed = true): ?array
    {
        if ($typed && $this->route !== null) {
            [$method, $url] = ($this->route)($method, $url);
        }
        $options = [
            'headers' => array_merge(['Accept' => 'application/json'], $headers),
            'http_errors' => false,
        ];
        if ($body !== null) {
            $options['headers']['Content-Type'] = 'application/json';
            $options['json'] = $body;
        }

        try {
            $response = $this->http->request($method, $url, $options);
        } catch (RequestException $e) {
            if ($e->hasResponse()) {
                $response = $e->getResponse();
            } else {
                throw new FoxLoginError(
                    0,
                    'network_error',
                    'Could not reach Fox Login: ' . $e->getMessage(),
                    true
                );
            }
        } catch (GuzzleException $e) {
            throw new FoxLoginError(0, 'network_error', 'Could not reach Fox Login: ' . $e->getMessage(), true);
        }

        $status = $response->getStatusCode();
        if ($status === 204) {
            return null;
        }

        $text = (string) $response->getBody();
        $decoded = null;
        if ($text !== '') {
            $decoded = json_decode($text, true);
            if (!is_array($decoded)) {
                $decoded = null;
            }
        }

        if ($status < 200 || $status >= 300) {
            $error = (is_array($decoded) && isset($decoded['error']) && is_array($decoded['error']))
                ? $decoded['error']
                : [];
            $retryAfterHeader = $response->getHeaderLine('Retry-After');
            $retryAfter = $retryAfterHeader !== '' ? (int) $retryAfterHeader : null;
            $retryable = (bool) ($error['retryable'] ?? false) || $status === 429 || $status >= 500;

            throw new FoxLoginError(
                $status,
                is_string($error['code'] ?? null) ? $error['code'] : 'http_error',
                is_string($error['message'] ?? null) ? $error['message'] : "HTTP {$status}",
                $retryable,
                $retryAfter,
                is_string($error['region'] ?? null) ? $error['region'] : null,
                is_array($error['details'] ?? null) ? $error['details'] : []
            );
        }

        return $decoded;
    }
}
