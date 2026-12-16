<?php

declare(strict_types=1);

namespace FoxLogin\Tests;

use GuzzleHttp\Client;
use GuzzleHttp\Exception\ConnectException;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Promise\Create;
use GuzzleHttp\Psr7\Response;
use Psr\Http\Message\RequestInterface;

/**
 * A fake Fox Login for the discovery tests: serves `$doc` (or `$docStatus`, or a network
 * error) at the discovery path of every host, with an ETag and `If-None-Match` → 304, and
 * answers API calls from `$routes` keyed `"METHOD host/path"` or `"METHOD /path"` (the path as
 * sent, percent-encoded). Records every request.
 */
final class FakeFox
{
    public const WELL_KNOWN = '/.well-known/foxlogin-configuration';

    /** @var array<string, mixed>|null */
    public ?array $doc = null;
    public ?int $docStatus = null;
    public bool $networkError = false;
    public string $etag = 'v1';
    public string $cacheControl = 'public, max-age=300';
    /** @var array<string, array{0: int, 1: mixed}|\Closure(RequestInterface): array{0: int, 1: mixed}> */
    public array $routes = [];
    /** @var array<int, RequestInterface> */
    public array $calls = [];
    public Client $client;

    /**
     * @param array<string, mixed>|null $doc
     * @param array<string, mixed> $routes
     */
    public function __construct(?array $doc = null, array $routes = [])
    {
        $this->doc = $doc;
        $this->routes = $routes;
        $this->client = new Client(['handler' => HandlerStack::create(function (RequestInterface $request, array $options) {
            $this->calls[] = $request;
            $uri = $request->getUri();
            if ($uri->getPath() === self::WELL_KNOWN) {
                if ($this->networkError) {
                    return Create::rejectionFor(new ConnectException('connection refused', $request));
                }
                if ($this->docStatus !== null) {
                    return Create::promiseFor(new Response($this->docStatus, [], '{"error":{"code":"discovery_unavailable","message":"x"}}'));
                }
                $etag = '"' . $this->etag . '"';
                $headers = ['ETag' => $etag, 'Cache-Control' => $this->cacheControl];
                if ($request->getHeaderLine('If-None-Match') === $etag) {
                    return Create::promiseFor(new Response(304, $headers));
                }
                return Create::promiseFor(new Response(200, $headers + ['Content-Type' => 'application/json'], json_encode($this->doc, JSON_THROW_ON_ERROR)));
            }
            $host = $uri->getHost() . ($uri->getPort() !== null ? ':' . $uri->getPort() : '');
            $route = $this->routes[$request->getMethod() . ' ' . $host . $uri->getPath()]
                ?? $this->routes[$request->getMethod() . ' ' . $uri->getPath()] ?? null;
            if ($route === null) {
                return Create::promiseFor(new Response(404, [], json_encode(['error' => ['code' => 'not_found', 'message' => $request->getMethod() . ' ' . $host . $uri->getPath()]], JSON_THROW_ON_ERROR)));
            }
            [$status, $body] = $route instanceof \Closure ? $route($request) : $route;
            return Create::promiseFor(new Response($status, [], $status === 204 ? '' : json_encode($body, JSON_THROW_ON_ERROR)));
        })]);
    }

    /** @return array<int, RequestInterface> */
    public function docs(): array
    {
        return array_values(array_filter($this->calls, static fn (RequestInterface $r): bool => $r->getUri()->getPath() === self::WELL_KNOWN));
    }

    /** @return array<int, string> `host/path` of every API call */
    public function api(): array
    {
        $out = [];
        foreach ($this->calls as $r) {
            if ($r->getUri()->getPath() !== self::WELL_KNOWN) {
                $out[] = $r->getUri()->getHost() . $r->getUri()->getPath();
            }
        }
        return $out;
    }

    /** @return array<int, string> */
    public function docHosts(): array
    {
        return array_map(static fn (RequestInterface $r): string => $r->getUri()->getHost(), $this->docs());
    }
}
