<?php

declare(strict_types=1);

namespace Paymos\Flight;

/**
 * Fail-closed exception raised when the Paymos API origin responds with an HTTP 3xx redirect.
 * Redirects are NEVER followed for authenticated Merchant API requests.
 */
final class PaymosRedirectException extends PaymosApiException
{
    private int $redirectStatus;

    public function __construct(int $redirectStatus)
    {
        $this->redirectStatus = $redirectStatus;
        parent::__construct(
            PaymosProblemDetails::create(
                502,
                'redirect_not_allowed',
                'Paymos API returned an unexpected HTTP redirect; redirects are never followed.',
                'Bad Gateway'
            )
        );
    }

    public function getRedirectStatus(): int
    {
        return $this->redirectStatus;
    }
}
