<?php

declare(strict_types=1);

namespace Paymos\Flight\Http;

use Paymos\Flight\PaymosApiException;

/**
 * Pluggable HTTP transport abstraction for PaymosClient.
 */
interface PaymosTransportInterface
{
    /**
     * Send a single HTTP request with bounded response reading and zero redirect following.
     *
     * @param array<string, string> $headers
     * @throws PaymosApiException
     */
    public function send(
        string $method,
        string $url,
        array $headers,
        ?string $body,
        int $timeoutSeconds,
        bool $allowLoopbackHttp,
        int $maxResponseBytes
    ): HttpResponse;
}
