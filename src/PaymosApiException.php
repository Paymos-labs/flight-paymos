<?php

declare(strict_types=1);

namespace Paymos\Flight;

use Throwable;

/**
 * Exception raised when Paymos Merchant API v1 returns an HTTP >= 400 error,
 * an invalid/oversized response, or a transport failure.
 */
class PaymosApiException extends PaymosException
{
    private ?int $retryAfterSeconds;

    public function __construct(
        PaymosProblemDetails $problem,
        ?int $retryAfterSeconds = null,
        ?Throwable $previous = null
    ) {
        $this->retryAfterSeconds = $retryAfterSeconds;
        parent::__construct($problem, $previous);
    }

    public function getRetryAfterSeconds(): ?int
    {
        return $this->retryAfterSeconds;
    }
}
