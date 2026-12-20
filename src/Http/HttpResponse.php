<?php

declare(strict_types=1);

namespace Paymos\Flight\Http;

/**
 * Immutable HTTP response returned by a PaymosTransportInterface implementation.
 */
final class HttpResponse
{
    public readonly int $statusCode;

    /** @var array<string, list<string>> Lowercase-keyed response headers */
    public readonly array $headers;

    public readonly string $body;

    /**
     * @param array<string, string|list<string>> $headers
     */
    public function __construct(int $statusCode, array $headers, string $body)
    {
        $this->statusCode = $statusCode;
        $normalized = [];
        foreach ($headers as $name => $value) {
            if (!is_string($name) || $name === '') {
                continue;
            }
            $lower = strtolower($name);
            if (is_array($value)) {
                foreach ($value as $v) {
                    if (is_string($v)) {
                        $normalized[$lower][] = $v;
                    }
                }
            } elseif (is_string($value)) {
                $normalized[$lower][] = $value;
            }
        }
        $this->headers = $normalized;
        $this->body = $body;
    }

    public function getHeader(string $name): ?string
    {
        $values = $this->headers[strtolower($name)] ?? null;
        if ($values === null || $values === []) {
            return null;
        }

        return $values[0];
    }

    /**
     * @return list<string>
     */
    public function getHeaderValues(string $name): array
    {
        return $this->headers[strtolower($name)] ?? [];
    }
}
