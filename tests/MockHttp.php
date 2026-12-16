<?php

declare(strict_types=1);

namespace FoxLogin\Tests;

use GuzzleHttp\Client;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Middleware;
use GuzzleHttp\Promise\Create;
use GuzzleHttp\Psr7\Response;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\ResponseInterface;

/**
 * Builds a Guzzle client backed by a `MockHandler` and records every request made through it.
 *
 * Queued responses answer the calls in order. Region lookups an older single-region server
 * doesn't know (`/v1/client/locate`, and `/v1/client/app` unless `$appConfig` is set) answer 404
 * without using the queue or being recorded, so the SDK falls back to the entry host; so does
 * the discovery document (a server without discovery: the built-in hosts and paths). Set
 * `$router` to answer every request from a function instead (multi-region tests).
 */
final class MockHttp
{
    public Client $client;
    /** @var array<int, array{request: RequestInterface}> */
    public array $requests = [];
    /** @var array<string, mixed>|null Body served for `GET /v1/client/app` when set. */
    public ?array $appConfig = null;
    /** @var (\Closure(RequestInterface): ResponseInterface)|null */
    public ?\Closure $router = null;
    private MockHandler $handler;

    public function __construct()
    {
        $this->handler = new MockHandler();
        $base = function (RequestInterface $request, array $options) {
            if ($this->router !== null) {
                return Create::promiseFor(($this->router)($request));
            }
            if ($this->appConfig !== null && $request->getUri()->getPath() === '/v1/client/app') {
                return Create::promiseFor(new Response(200, [], json_encode($this->appConfig, JSON_THROW_ON_ERROR)));
            }
            return ($this->handler)($request, $options);
        };
        $stack = HandlerStack::create($base);
        $stack->push(function (callable $next) {
            return function (RequestInterface $request, array $options) use ($next) {
                $path = $request->getUri()->getPath();
                if ($path === '/.well-known/foxlogin-configuration') {
                    // A server without discovery: the SDK uses its built-in hosts and paths.
                    return Create::promiseFor(new Response(404, [], '{"error":{"code":"not_found","message":"Not found"}}'));
                }
                if ($this->router === null
                    && ($path === '/v1/client/locate' || ($path === '/v1/client/app' && $this->appConfig === null))) {
                    return Create::promiseFor(new Response(404, [], '{"error":{"code":"not_found","message":"Not found"}}'));
                }
                return $next($request, $options);
            };
        });
        // The region-lookup middleware above sits outside the history, so its 404s are not recorded.
        $stack->push(Middleware::history($this->requests));
        $this->client = new Client(['handler' => $stack]);
    }

    /**
     * `host + path` of every recorded request, e.g. `tr.auth.foxlogin.app/v1/client/sign_up`.
     *
     * @return array<int, string>
     */
    public function hostPaths(): array
    {
        return array_map(
            static fn (array $entry): string => $entry['request']->getUri()->getHost() . $entry['request']->getUri()->getPath(),
            $this->requests
        );
    }

    /**
     * @param array<string, mixed>|null $body
     * @param array<string, string> $headers
     */
    public function queue(int $status, ?array $body = null, array $headers = []): void
    {
        $this->handler->append(new Response(
            $status,
            $headers,
            $body !== null ? json_encode($body, JSON_THROW_ON_ERROR) : null
        ));
    }

    public function lastRequest(): ?RequestInterface
    {
        $last = end($this->requests);
        return $last === false ? null : $last['request'];
    }

    /**
     * @return array<string, mixed>
     */
    public function lastRequestBody(): array
    {
        $request = $this->lastRequest();
        if ($request === null) {
            return [];
        }
        $decoded = json_decode((string) $request->getBody(), true);
        return is_array($decoded) ? $decoded : [];
    }
}
