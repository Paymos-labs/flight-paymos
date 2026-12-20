<?php

declare(strict_types=1);

namespace Paymos\Flight;

/**
 * Exception raised when Paymos webhook HTTP framing, signature verification,
 * strict envelope validation, environment check, or replay check fails.
 * Always carries a caller-safe, non-oracle RFC 9457 PaymosProblemDetails instance.
 */
final class WebhookVerificationException extends PaymosException
{
    private string $reasonCode;

    public function __construct(PaymosProblemDetails $problem, string $reasonCode = 'invalid_signature')
    {
        $this->reasonCode = $reasonCode;
        parent::__construct($problem);
    }

    public function getReasonCode(): string
    {
        return $this->reasonCode;
    }
}
