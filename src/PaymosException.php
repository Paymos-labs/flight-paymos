<?php

declare(strict_types=1);

namespace Paymos\Flight;

use RuntimeException;
use Throwable;

/**
 * Base runtime exception for Paymos FlightPHP plugin failures.
 * Always carries a caller-safe, redacted RFC 9457 PaymosProblemDetails instance.
 */
class PaymosException extends RuntimeException
{
    private PaymosProblemDetails $problem;

    public function __construct(PaymosProblemDetails $problem, ?Throwable $previous = null)
    {
        $this->problem = $problem;
        parent::__construct($problem->toSafeSummary(), $problem->getStatus(), $previous);
    }

    public function getProblemDetails(): PaymosProblemDetails
    {
        return $this->problem;
    }

    public function getHttpStatus(): int
    {
        return $this->problem->getStatus();
    }

    public function getErrorCode(): ?string
    {
        return $this->problem->getCode();
    }
}
