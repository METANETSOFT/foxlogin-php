<?php

declare(strict_types=1);

namespace FoxLogin\Tests;

use GuzzleHttp\Client;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Middleware;
use GuzzleHttp\Psr7\Response;
use Psr\Http\Message\RequestInterface;

/** Builds a Guzzle client backed by a `MockHandler` and records every request made through it. */
final class MockHttp
{
    public Client $client;
    /** @var array<int, RequestInterface> */
    public array $requests = [];
    private MockHandler $handler;

    public function __construct()
    {
        $this->handler = new MockHandler();
        $stack = HandlerStack::create($this->handler);
        $stack->push(Middleware::history($this->requests));
        $this->client = new Client(['handler' => $stack]);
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
