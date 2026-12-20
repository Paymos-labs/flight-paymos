<?php

declare(strict_types=1);

namespace Paymos\Flight;

use InvalidArgumentException;

/**
 * Immutable, strictly validated configuration for PaymosClient and PaymosFlightPlugin.
 *
 * Security invariants:
 * - Origin locked to https://api.paymos.io unless explicit boolean $allowLoopbackHttp === true
 * - Validates API key/secret prefixes and environment parity when provided
 * - Validates webhook signing secrets (whsec_*) and tolerance bounds (0..86400s)
 * - Sanitized __debugInfo() never exposes raw API secrets or webhook secrets
 */
final class PaymosConfig
{
    public readonly ?string $apiKey;
    public readonly ?string $apiSecret;
    public readonly ?string $projectId;
    public readonly string $baseUrl;
    public readonly bool $allowLoopbackHttp;
    public readonly int $timeoutSeconds;
    public readonly int $maxRetries;
    public readonly int $baseRetryDelayMs;
    public readonly int $maxRetryAfterSeconds;
    public readonly ?string $webhookSecret;
    public readonly ?string $previousWebhookSecret;
    public readonly int $webhookToleranceSeconds;
    public readonly ?string $expectedWebhookEnvironment;
    public readonly int $webhookReplayTtlSeconds;
    public readonly bool $requireKnownWebhookEventType;

    /** @var array{role:'payment'|'payout', environment:'live'|'sandbox', masked_key:string}|null */
    private readonly ?array $keyMetadata;

    /**
     * @throws InvalidArgumentException
     */
    public function __construct(
        ?string $apiKey = null,
        ?string $apiSecret = null,
        ?string $projectId = null,
        string $baseUrl = PaymosCatalog::API_BASE_URL,
        bool $allowLoopbackHttp = false,
        int $timeoutSeconds = PaymosCatalog::DEFAULT_TIMEOUT_SECONDS,
        int $maxRetries = PaymosCatalog::DEFAULT_MAX_RETRIES,
        int $baseRetryDelayMs = PaymosCatalog::DEFAULT_BASE_RETRY_DELAY_MS,
        int $maxRetryAfterSeconds = 60,
        ?string $webhookSecret = null,
        ?string $previousWebhookSecret = null,
        int $webhookToleranceSeconds = PaymosCatalog::DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
        ?string $expectedWebhookEnvironment = null,
        int $webhookReplayTtlSeconds = 86400,
        bool $requireKnownWebhookEventType = false
    ) {
        $this->baseUrl = PaymosSigner::validateApiBaseUrl($baseUrl, $allowLoopbackHttp);
        $this->allowLoopbackHttp = $allowLoopbackHttp;

        $hasKey = ($apiKey !== null && $apiKey !== '');
        $hasSecret = ($apiSecret !== null && $apiSecret !== '');
        if ($hasKey !== $hasSecret) {
            throw new InvalidArgumentException('Both apiKey and apiSecret must be provided together (or both omitted).');
        }
        if ($hasKey && $hasSecret) {
            $this->keyMetadata = PaymosRedactor::validateCredentialPair((string) $apiKey, (string) $apiSecret);
            $this->apiKey = (string) $apiKey;
            $this->apiSecret = (string) $apiSecret;
        } else {
            $this->keyMetadata = null;
            $this->apiKey = null;
            $this->apiSecret = null;
        }

        if ($projectId !== null && $projectId !== '') {
            $this->projectId = PaymosCatalog::validateProjectId($projectId);
        } else {
            $this->projectId = null;
        }

        if ($timeoutSeconds < PaymosCatalog::MIN_TIMEOUT_SECONDS || $timeoutSeconds > PaymosCatalog::MAX_TIMEOUT_SECONDS) {
            throw new InvalidArgumentException(
                'timeoutSeconds must be between '
                . PaymosCatalog::MIN_TIMEOUT_SECONDS
                . ' and '
                . PaymosCatalog::MAX_TIMEOUT_SECONDS
                . '.'
            );
        }
        $this->timeoutSeconds = $timeoutSeconds;

        if ($maxRetries < 0 || $maxRetries > PaymosCatalog::MAX_RETRIES_LIMIT) {
            throw new InvalidArgumentException(
                'maxRetries must be between 0 and ' . PaymosCatalog::MAX_RETRIES_LIMIT . '.'
            );
        }
        $this->maxRetries = $maxRetries;

        if ($baseRetryDelayMs < 0 || $baseRetryDelayMs > 30000) {
            throw new InvalidArgumentException('baseRetryDelayMs must be between 0 and 30000.');
        }
        $this->baseRetryDelayMs = $baseRetryDelayMs;

        if ($maxRetryAfterSeconds < 1 || $maxRetryAfterSeconds > 300) {
            throw new InvalidArgumentException('maxRetryAfterSeconds must be between 1 and 300.');
        }
        $this->maxRetryAfterSeconds = $maxRetryAfterSeconds;

        if ($webhookSecret !== null && $webhookSecret !== '') {
            $this->webhookSecret = PaymosRedactor::validateWebhookSecret($webhookSecret);
        } else {
            $this->webhookSecret = null;
        }

        if ($previousWebhookSecret !== null && $previousWebhookSecret !== '') {
            if ($this->webhookSecret === null) {
                throw new InvalidArgumentException('previousWebhookSecret cannot be configured without a primary webhookSecret.');
            }
            $this->previousWebhookSecret = PaymosRedactor::validateWebhookSecret($previousWebhookSecret);
        } else {
            $this->previousWebhookSecret = null;
        }

        if (
            $webhookToleranceSeconds < PaymosCatalog::MIN_WEBHOOK_TOLERANCE_SECONDS
            || $webhookToleranceSeconds > PaymosCatalog::MAX_WEBHOOK_TOLERANCE_SECONDS
        ) {
            throw new InvalidArgumentException(
                'webhookToleranceSeconds must be between '
                . PaymosCatalog::MIN_WEBHOOK_TOLERANCE_SECONDS
                . ' and '
                . PaymosCatalog::MAX_WEBHOOK_TOLERANCE_SECONDS
                . '.'
            );
        }
        $this->webhookToleranceSeconds = $webhookToleranceSeconds;

        if (
            $expectedWebhookEnvironment !== null
            && $expectedWebhookEnvironment !== 'live'
            && $expectedWebhookEnvironment !== 'sandbox'
        ) {
            throw new InvalidArgumentException('expectedWebhookEnvironment must be "live", "sandbox", or null.');
        }
        $this->expectedWebhookEnvironment = $expectedWebhookEnvironment;

        if ($webhookReplayTtlSeconds < 1 || $webhookReplayTtlSeconds > 604800) {
            throw new InvalidArgumentException('webhookReplayTtlSeconds must be between 1 and 604800 seconds.');
        }
        $this->webhookReplayTtlSeconds = $webhookReplayTtlSeconds;
        $this->requireKnownWebhookEventType = $requireKnownWebhookEventType;
    }

    /**
     * @return array{role:'payment'|'payout', environment:'live'|'sandbox', masked_key:string}|null
     */
    public function getKeyMetadata(): ?array
    {
        return $this->keyMetadata;
    }

    /**
     * Collect all active raw secrets so redaction helpers can explicitly scrub them from error paths.
     *
     * @return list<string>
     */
    public function collectActiveSecrets(): array
    {
        $secrets = [];
        foreach ([$this->apiSecret, $this->webhookSecret, $this->previousWebhookSecret] as $candidate) {
            if (is_string($candidate) && $candidate !== '') {
                $secrets[] = $candidate;
            }
        }

        return $secrets;
    }

    /**
     * @return array<string, mixed>
     */
    public function __debugInfo(): array
    {
        return [
            'apiKey'                       => $this->apiKey !== null ? PaymosRedactor::maskKey($this->apiKey) : null,
            'apiSecret'                    => $this->apiSecret !== null ? PaymosRedactor::REDACTED : null,
            'projectId'                    => $this->projectId,
            'baseUrl'                      => $this->baseUrl,
            'allowLoopbackHttp'            => $this->allowLoopbackHttp,
            'timeoutSeconds'               => $this->timeoutSeconds,
            'maxRetries'                   => $this->maxRetries,
            'baseRetryDelayMs'             => $this->baseRetryDelayMs,
            'maxRetryAfterSeconds'         => $this->maxRetryAfterSeconds,
            'webhookSecret'                => $this->webhookSecret !== null ? PaymosRedactor::REDACTED : null,
            'previousWebhookSecret'        => $this->previousWebhookSecret !== null ? PaymosRedactor::REDACTED : null,
            'webhookToleranceSeconds'      => $this->webhookToleranceSeconds,
            'expectedWebhookEnvironment'   => $this->expectedWebhookEnvironment,
            'webhookReplayTtlSeconds'      => $this->webhookReplayTtlSeconds,
            'requireKnownWebhookEventType' => $this->requireKnownWebhookEventType,
        ];
    }
}
