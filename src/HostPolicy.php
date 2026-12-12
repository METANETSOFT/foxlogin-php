<?php

declare(strict_types=1);

namespace FoxLogin;

/**
 * The host check of the discovery document: `https` on `foxlogin.app` or a name under it; or a
 * host the developer trusted (`allowedHosts`, the host of a custom `baseUrl` / `discoveryUrl`),
 * which may use `http` only on `localhost`, `127.0.0.1` and `::1`.
 *
 * @internal
 */
final class HostPolicy
{
    /** @var array<int, string> */
    private array $hostnames = [];
    /** @var array<int, string> */
    private array $origins = [];

    /**
     * @param array<int, string|null> $explicit URLs whose host names are trusted
     * @param array<int, string> $allowedHosts host names, or origins (`http://localhost:8081`)
     */
    public function __construct(array $explicit = [], array $allowedHosts = [])
    {
        foreach ($explicit as $url) {
            if (is_string($url) && $url !== '') {
                $host = parse_url($url, PHP_URL_HOST);
                if (is_string($host) && $host !== '') {
                    $this->hostnames[] = strtolower(trim($host, '[]'));
                }
            }
        }
        foreach ($allowedHosts as $entry) {
            $value = strtolower(trim((string) $entry));
            if ($value === '') {
                continue;
            }
            if (str_contains($value, '://')) {
                $origin = self::origin($value);
                if ($origin !== null) {
                    $this->origins[] = $origin;
                }
            } else {
                $this->hostnames[] = trim($value, '[]');
            }
        }
    }

    /** A key for sharing a discovery client between equal policies. */
    public function key(): string
    {
        return implode(',', $this->hostnames) . '|' . implode(',', $this->origins);
    }

    public static function origin(string $url): ?string
    {
        $parts = parse_url($url);
        if (!is_array($parts) || !isset($parts['scheme'], $parts['host']) || $parts['host'] === '') {
            return null;
        }
        $scheme = strtolower($parts['scheme']);
        $host = strtolower(trim($parts['host'], '[]'));
        if (str_contains($host, ':')) {
            $host = '[' . $host . ']';
        }
        $port = $parts['port'] ?? null;
        if (($scheme === 'http' && $port === 80) || ($scheme === 'https' && $port === 443)) {
            $port = null;
        }
        return $scheme . '://' . $host . ($port !== null ? ':' . $port : '');
    }

    public function allows(mixed $url): bool
    {
        if (!is_string($url) || $url === '') {
            return false;
        }
        $parts = parse_url($url);
        if (!is_array($parts) || !isset($parts['scheme'], $parts['host']) || isset($parts['user']) || isset($parts['pass'])) {
            return false;
        }
        $scheme = strtolower($parts['scheme']);
        $host = strtolower(trim($parts['host'], '[]'));
        if ($host === '' || preg_match('/[\s@]/', $host) === 1) {
            return false;
        }
        if ($scheme === 'https' && ($host === 'foxlogin.app' || str_ends_with($host, '.foxlogin.app'))) {
            return true;
        }
        if (!in_array($host, $this->hostnames, true) && !in_array(self::origin($url), $this->origins, true)) {
            return false;
        }
        if ($scheme === 'https') {
            return true;
        }
        return $scheme === 'http' && in_array($host, ['localhost', '127.0.0.1', '::1'], true);
    }
}
