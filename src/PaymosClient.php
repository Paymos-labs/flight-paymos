<?php

declare(strict_types=1);

namespace Paymos\Flight;

use DateTimeImmutable;
use InvalidArgumentException;
use Paymos\Flight\Http\CurlPaymosTransport;
use Paymos\Flight\Http\HttpResponse;
use Paymos\Flight\Http\PaymosTransportInterface;
use RuntimeException;

/**
 * Hardened Paymos Merchant API v1 client for PHP 8.2+ and FlightPHP v3.
 *
 * Security & wire-contract invariants:
 * - Strictly locked to https://api.paymos.io unless explicit boolean allowLoopbackHttp=true
 * - Canonical HMAC-SHA256 signing (Authorization: HMAC-SHA256 {api_key}:{base64} + X-Request-Timestamp)
 * - Route-to-key role enforcement (pk_* for invoices/channels/refunds, rk_* for balances/withdrawals,
 *   unsigned anonymous GET /v1/time)
 * - Fail-closed 3xx redirect rejection (PaymosRedirectException; never followed)
 * - Bounded <= 1 MiB response reading + strict duplicate-key-rejecting RFC 8259 JSON decoding
 * - 429 Retry-After (GET/HEAD/OPTIONS/POST) and 5xx/transport (GET/HEAD/OPTIONS only) retries
 *   with fresh HMAC timestamps on every attempt
 */
final class PaymosClient
{
    private const IDEMPOTENT_METHODS = ['GET', 'HEAD', 'OPTIONS'];
    private const RATE_LIMIT_RETRY_METHODS = ['GET', 'HEAD', 'OPTIONS', 'POST'];

    private PaymosConfig $config;
    private PaymosTransportInterface $transport;

    /** @var callable(): int */
    private $clock;

    /** @var callable(int): void */
    private $sleeper;

    /**
     * @param (callable(): int)|null      $clock
     * @param (callable(int): void)|null  $sleeper
     */
    public function __construct(
        PaymosConfig $config,
        ?PaymosTransportInterface $transport = null,
        ?callable $clock = null,
        ?callable $sleeper = null
    ) {
        $this->config = $config;
        $this->transport = $transport ?? new CurlPaymosTransport();
        $this->clock = $clock ?? static fn(): int => time();
        $this->sleeper = $sleeper ?? static function (int $delayMs): void {
            if ($delayMs > 0) {
                usleep($delayMs * 1000);
            }
        };
    }

    public function getConfig(): PaymosConfig
    {
        return $this->config;
    }

    /**
     * Fetch Paymos API server time via unsigned anonymous GET /v1/time.
     * Never sends Authorization or X-Request-Timestamp headers.
     * Validates canonical positive integer `server_time`.
     *
     * @return array<string, mixed>
     * @throws PaymosApiException
     */
    public function getServerTime(): array
    {
        $response = $this->executeUnsignedRequest('GET', '/v1/time');
        if (
            !isset($response['server_time'])
            || !is_int($response['server_time'])
            || $response['server_time'] <= 0
            || $response['server_time'] > PaymosCatalog::MAX_UNIX_TIMESTAMP
        ) {
            throw $this->invalidUpstreamPayload('Paymos GET /v1/time response missing valid integer server_time.');
        }

        return $response;
    }

    /**
     * Create a Hosted Checkout invoice via signed POST /v1/invoices (Payment key pk_*).
     *
     * @param array<string, mixed> $params
     * @return array<string, mixed>
     * @throws InvalidArgumentException|PaymosApiException
     */
    public function createInvoice(array $params): array
    {
        $allowedKeys = [
            'project_id'           => true,
            'amount'               => true,
            'currency'             => true,
            'external_order_id'    => true,
            'network'              => true,
            'customer_fee_percent' => true,
            'client_id'            => true,
            'products'             => true,
        ];
        self::assertAllowedKeys($params, $allowedKeys, 'createInvoice');

        $rawProjectId = $params['project_id'] ?? $this->config->projectId;
        if (!is_string($rawProjectId) || $rawProjectId === '') {
            throw new InvalidArgumentException('project_id is required to create a Paymos invoice.');
        }
        $projectId = PaymosCatalog::validateProjectId($rawProjectId);

        if (!isset($params['currency']) || !is_string($params['currency'])) {
            throw new InvalidArgumentException('currency must be a supported Paymos currency code string.');
        }
        $currency = $params['currency'];
        if (!PaymosCatalog::isSupportedCurrency($currency)) {
            throw new InvalidArgumentException(
                'Unsupported currency: must be one of the 45 ISO 4217 fiats, 4 stablecoins (USDT, USDC, USD1, DAI), or gold-backed XAUT.'
            );
        }

        if (!isset($params['amount']) || !is_string($params['amount'])) {
            throw new InvalidArgumentException('amount must be a canonical positive decimal string.');
        }
        $amount = PaymosCatalog::validateAmountForCurrency($params['amount'], $currency);

        if (!isset($params['external_order_id']) || !is_string($params['external_order_id'])) {
            throw new InvalidArgumentException('external_order_id must be a non-empty string (1..128 chars).');
        }
        $externalOrderId = self::validateExternalOrderId($params['external_order_id'], 128, true);

        $payload = [
            'project_id'        => $projectId,
            'amount'            => $amount,
            'currency'          => $currency,
            'external_order_id' => $externalOrderId,
        ];

        $isFiat = PaymosCatalog::isFiatCurrency($currency);
        if (array_key_exists('network', $params) && $params['network'] !== null) {
            if ($isFiat) {
                throw new InvalidArgumentException('Fiat-denominated invoices must never specify a blockchain network.');
            }
            if (!is_string($params['network']) || !PaymosCatalog::isDepositNetwork($params['network'])) {
                throw new InvalidArgumentException('network must be one of Paymos\'s 13 supported mainnet deposit networks.');
            }
            if (!in_array($currency, PaymosCatalog::tokensForNetwork($params['network']), true)) {
                throw new InvalidArgumentException(
                    "Asset {$currency} is not accepted on deposit network {$params['network']}."
                );
            }
            $payload['network'] = $params['network'];
        }

        if (array_key_exists('customer_fee_percent', $params) && $params['customer_fee_percent'] !== null) {
            $pct = $params['customer_fee_percent'];
            if (!is_int($pct) || $pct < 0 || $pct > 100) {
                throw new InvalidArgumentException('customer_fee_percent must be an integer between 0 and 100.');
            }
            $payload['customer_fee_percent'] = $pct;
        }

        if (array_key_exists('client_id', $params) && $params['client_id'] !== null) {
            if (!is_string($params['client_id'])) {
                throw new InvalidArgumentException('client_id must be a string up to 200 characters.');
            }
            $clientId = trim($params['client_id']);
            if (
                $clientId === ''
                || PaymosRedactor::utf8Length($clientId) > 200
                || PaymosRedactor::containsControlChar($clientId)
                || PaymosRedactor::containsFormatChar($clientId)
                || PaymosRedactor::containsAnchoredSecretPrefix($clientId, false)
            ) {
                throw new InvalidArgumentException('client_id must be 1..200 clean printable characters.');
            }
            $payload['client_id'] = $clientId;
        }

        if (array_key_exists('products', $params) && $params['products'] !== null) {
            $payload['products'] = self::validateProducts($params['products']);
        }

        $response = $this->executeSignedRequest('POST', '/v1/invoices', '', $payload);
        $this->validateInvoiceResponse($response, null, true);

        return $response;
    }

    /**
     * Fetch a single invoice by ID via signed GET /v1/invoices/{invoiceId} (Payment key pk_*).
     *
     * @return array<string, mixed>
     * @throws InvalidArgumentException|PaymosApiException
     */
    public function getInvoice(string $invoiceId): array
    {
        $cleanId = PaymosCatalog::validateInvoiceId($invoiceId);
        $response = $this->executeSignedRequest('GET', '/v1/invoices/' . $cleanId);
        $this->validateInvoiceResponse($response, $cleanId, false);

        return $response;
    }

    /**
     * List invoices via signed GET /v1/invoices (Payment key pk_*).
     *
     * Enforces 0 <= created_from < created_to <= 253_402_300_799 and rejects duplicate status filters.
     *
     * @param array<string, mixed> $filters
     * @return array<string, mixed>
     * @throws InvalidArgumentException|PaymosApiException
     */
    public function listInvoices(array $filters = []): array
    {
        $allowed = [
            'project_id'        => true,
            'status'            => true,
            'created_from'      => true,
            'created_to'        => true,
            'external_order_id' => true,
            'cursor'            => true,
            'limit'             => true,
        ];
        self::assertAllowedKeys($filters, $allowed, 'listInvoices');

        $query = [];
        if (array_key_exists('project_id', $filters) && $filters['project_id'] !== null) {
            if (!is_string($filters['project_id'])) {
                throw new InvalidArgumentException('project_id filter must be a string.');
            }
            $query['project_id'] = PaymosCatalog::validateProjectId($filters['project_id']);
        }
        if (array_key_exists('status', $filters) && $filters['status'] !== null) {
            $query['status'] = self::validateUniqueEnumFilter(
                $filters['status'],
                PaymosCatalog::INVOICE_STATUSES,
                'status'
            );
        }
        [$createdFrom, $createdTo] = self::validateUnixRangeFilter(
            $filters['created_from'] ?? null,
            $filters['created_to'] ?? null,
            false
        );
        if ($createdFrom !== null) {
            $query['created_from'] = $createdFrom;
        }
        if ($createdTo !== null) {
            $query['created_to'] = $createdTo;
        }
        if (array_key_exists('external_order_id', $filters) && $filters['external_order_id'] !== null) {
            if (!is_string($filters['external_order_id'])) {
                throw new InvalidArgumentException('external_order_id filter must be a string.');
            }
            $query['external_order_id'] = self::validateExternalOrderId($filters['external_order_id'], 128, false);
        }
        self::applyCursorAndLimit($filters, $query);

        $response = $this->executeSignedRequest('GET', '/v1/invoices', $query);
        $this->validateListItems($response, fn(array $item) => $this->validateInvoiceResponse($item, null, false));

        return $response;
    }

    /**
     * Confirm crypto currency & deposit network on an awaiting_client invoice via signed
     * POST /v1/invoices/{invoiceId}/confirm-payment (Payment key pk_*).
     *
     * @return array<string, mixed>
     * @throws InvalidArgumentException|PaymosApiException
     */
    public function confirmInvoicePayment(string $invoiceId, string $currency, string $network): array
    {
        $cleanId = PaymosCatalog::validateInvoiceId($invoiceId);
        if (!PaymosCatalog::isCryptoCurrency($currency)) {
            throw new InvalidArgumentException(
                'confirmInvoicePayment currency must be one of USDT, USDC, USD1, DAI, or XAUT.'
            );
        }
        if (!PaymosCatalog::isDepositNetwork($network)) {
            throw new InvalidArgumentException(
                'confirmInvoicePayment network must be one of Paymos\'s 13 supported mainnet deposit networks.'
            );
        }
        if (!in_array($currency, PaymosCatalog::tokensForNetwork($network), true)) {
            throw new InvalidArgumentException("Asset {$currency} is not accepted on deposit network {$network}.");
        }

        $response = $this->executeSignedRequest('POST', '/v1/invoices/' . $cleanId . '/confirm-payment', '', [
            'currency' => $currency,
            'network'  => $network,
        ]);
        $this->validateInvoiceResponse($response, $cleanId, false);

        return $response;
    }

    /**
     * Cancel an awaiting_client invoice via signed POST /v1/invoices/{invoiceId}/cancel (Payment key pk_*).
     * Reason must be 1..500 UTF-16 code units.
     *
     * @return array<string, mixed>
     * @throws InvalidArgumentException|PaymosApiException
     */
    public function cancelInvoice(string $invoiceId, string $reason): array
    {
        $cleanId = PaymosCatalog::validateInvoiceId($invoiceId);
        $trimmed = self::validateCancelReason($reason);

        $response = $this->executeSignedRequest('POST', '/v1/invoices/' . $cleanId . '/cancel', '', [
            'reason' => $trimmed,
        ]);
        $this->validateInvoiceResponse($response, $cleanId, false);

        return $response;
    }

    /**
     * Create a reusable multi-network Payment Channel via signed POST /v1/payment-channels (Payment key pk_*).
     * Strictly sends the 2-field payload {project_id, external_id}.
     *
     * @return array<string, mixed>
     * @throws InvalidArgumentException|PaymosApiException
     */
    public function createPaymentChannel(string $projectId, string $externalId): array
    {
        $cleanProjectId = PaymosCatalog::validateProjectId($projectId);
        $cleanExternalId = self::validateChannelExternalId($externalId);

        $response = $this->executeSignedRequest('POST', '/v1/payment-channels', '', [
            'project_id'  => $cleanProjectId,
            'external_id' => $cleanExternalId,
        ]);
        $this->validatePaymentChannelResponse($response, null);

        return $response;
    }

    /**
     * Fetch a Payment Channel by ID via signed GET /v1/payment-channels/{channelId} (Payment key pk_*).
     *
     * @return array<string, mixed>
     * @throws InvalidArgumentException|PaymosApiException
     */
    public function getPaymentChannel(string $channelId): array
    {
        $cleanId = PaymosCatalog::validatePaymentChannelId($channelId);
        $response = $this->executeSignedRequest('GET', '/v1/payment-channels/' . $cleanId);
        $this->validatePaymentChannelResponse($response, $cleanId);

        return $response;
    }

    /**
     * List Payment Channels via signed GET /v1/payment-channels (Payment key pk_*).
     *
     * @param array<string, mixed> $filters
     * @return array<string, mixed>
     * @throws InvalidArgumentException|PaymosApiException
     */
    public function listPaymentChannels(array $filters = []): array
    {
        $allowed = [
            'project_id'  => true,
            'external_id' => true,
            'status'      => true,
            'cursor'      => true,
            'limit'       => true,
        ];
        self::assertAllowedKeys($filters, $allowed, 'listPaymentChannels');

        $query = [];
        if (array_key_exists('project_id', $filters) && $filters['project_id'] !== null) {
            if (!is_string($filters['project_id'])) {
                throw new InvalidArgumentException('project_id filter must be a string.');
            }
            $query['project_id'] = PaymosCatalog::validateProjectId($filters['project_id']);
        }
        if (array_key_exists('external_id', $filters) && $filters['external_id'] !== null) {
            if (!is_string($filters['external_id'])) {
                throw new InvalidArgumentException('external_id filter must be a string.');
            }
            $query['external_id'] = self::validateChannelExternalId($filters['external_id']);
        }
        if (array_key_exists('status', $filters) && $filters['status'] !== null) {
            $query['status'] = self::validateUniqueEnumFilter(
                $filters['status'],
                PaymosCatalog::PAYMENT_CHANNEL_STATUSES,
                'status'
            );
        }
        self::applyCursorAndLimit($filters, $query);

        $response = $this->executeSignedRequest('GET', '/v1/payment-channels', $query);
        $this->validateListItems($response, fn(array $item) => $this->validatePaymentChannelResponse($item, null));

        return $response;
    }

    /**
     * Block a Payment Channel via signed POST /v1/payment-channels/{channelId}/block (Payment key pk_*).
     *
     * @return array<string, mixed>
     * @throws InvalidArgumentException|PaymosApiException
     */
    public function blockPaymentChannel(string $channelId): array
    {
        $cleanId = PaymosCatalog::validatePaymentChannelId($channelId);
        $response = $this->executeSignedRequest('POST', '/v1/payment-channels/' . $cleanId . '/block');
        $this->validatePaymentChannelResponse($response, $cleanId);

        return $response;
    }

    /**
     * Unblock a Payment Channel via signed POST /v1/payment-channels/{channelId}/unblock (Payment key pk_*).
     *
     * @return array<string, mixed>
     * @throws InvalidArgumentException|PaymosApiException
     */
    public function unblockPaymentChannel(string $channelId): array
    {
        $cleanId = PaymosCatalog::validatePaymentChannelId($channelId);
        $response = $this->executeSignedRequest('POST', '/v1/payment-channels/' . $cleanId . '/unblock');
        $this->validatePaymentChannelResponse($response, $cleanId);

        return $response;
    }

    /**
     * Fetch a single Payment Channel deposit by ID via signed
     * GET /v1/payment-channel-deposits/{depositId} (Payment key pk_*).
     *
     * @return array<string, mixed>
     * @throws InvalidArgumentException|PaymosApiException
     */
    public function getPaymentChannelDeposit(string $depositId): array
    {
        $cleanId = PaymosCatalog::validatePaymentChannelDepositId($depositId);
        $response = $this->executeSignedRequest('GET', '/v1/payment-channel-deposits/' . $cleanId);
        $this->validateDepositResponse($response, $cleanId);

        return $response;
    }

    /**
     * Poll the Payment Channel deposits watermark feed via signed
     * GET /v1/payment-channel-deposits (Payment key pk_*).
     *
     * Canonical query filters strictly: limit, cursor, project_id (prj_*),
     * payment_channel_id (pc_*), confirmed_from (0..253_402_300_799).
     * Requires non-empty string next_cursor on every page and validates optional blocked watermark.
     *
     * @param array<string, mixed> $filters
     * @return array<string, mixed>
     * @throws InvalidArgumentException|PaymosApiException
     */
    public function listPaymentChannelDeposits(array $filters = []): array
    {
        $allowed = [
            'limit'              => true,
            'cursor'             => true,
            'project_id'         => true,
            'payment_channel_id' => true,
            'confirmed_from'     => true,
        ];
        self::assertAllowedKeys($filters, $allowed, 'listPaymentChannelDeposits');

        $query = [];
        if (array_key_exists('project_id', $filters) && $filters['project_id'] !== null) {
            if (!is_string($filters['project_id'])) {
                throw new InvalidArgumentException('project_id filter must be a string.');
            }
            $query['project_id'] = PaymosCatalog::validateProjectId($filters['project_id']);
        }
        if (array_key_exists('payment_channel_id', $filters) && $filters['payment_channel_id'] !== null) {
            if (!is_string($filters['payment_channel_id'])) {
                throw new InvalidArgumentException('payment_channel_id filter must be a string.');
            }
            $query['payment_channel_id'] = PaymosCatalog::validatePaymentChannelId($filters['payment_channel_id']);
        }
        if (array_key_exists('confirmed_from', $filters) && $filters['confirmed_from'] !== null) {
            $query['confirmed_from'] = self::validateBoundedTimestamp($filters['confirmed_from'], 'confirmed_from');
        }
        self::applyCursorAndLimit($filters, $query);

        $response = $this->executeSignedRequest('GET', '/v1/payment-channel-deposits', $query);

        $nextCursor = $response['next_cursor'] ?? null;
        if (
            !is_string($nextCursor)
            || trim($nextCursor) === ''
            || PaymosRedactor::containsControlChar($nextCursor)
        ) {
            throw $this->invalidUpstreamPayload(
                'Payment channel deposits watermark feed must return a non-empty string next_cursor.'
            );
        }

        if (array_key_exists('blocked', $response) && $response['blocked'] !== null) {
            $blocked = $response['blocked'];
            if (!is_array($blocked) || array_is_list($blocked)) {
                throw $this->invalidUpstreamPayload('Payment channel deposits blocked watermark must be a JSON object.');
            }
            $blockedDepositId = $blocked['deposit_id'] ?? null;
            $blockedReason = $blocked['reason'] ?? null;
            if (!is_string($blockedDepositId)) {
                throw $this->invalidUpstreamPayload('Blocked watermark missing deposit_id.');
            }
            try {
                PaymosCatalog::validatePaymentChannelDepositId($blockedDepositId);
            } catch (InvalidArgumentException) {
                throw $this->invalidUpstreamPayload('Blocked watermark deposit_id must have prefix "pcd_".');
            }
            if (!is_string($blockedReason) || trim($blockedReason) === '' || PaymosRedactor::containsControlChar($blockedReason)) {
                throw $this->invalidUpstreamPayload('Blocked watermark reason must be a non-empty string.');
            }
        }

        $this->validateListItems($response, fn(array $item) => $this->validateDepositResponse($item, null));

        return $response;
    }

    /**
     * Create a server-calculated invoice refund via signed POST /v1/refunds (Payment key pk_*).
     *
     * Refund external_order_id supports 1..200 characters with NO wgt_ prefix ban.
     * Amount and destination are server-calculated from first_sender.
     *
     * @return array<string, mixed>
     * @throws InvalidArgumentException|PaymosApiException
     */
    public function createRefund(string $invoiceId, string $mode, string $externalOrderId): array
    {
        $cleanInvoiceId = PaymosCatalog::validateInvoiceId($invoiceId);
        if (!in_array($mode, PaymosCatalog::REFUND_MODES, true)) {
            throw new InvalidArgumentException('Refund mode must be "full" or "overpayment".');
        }
        $cleanExternalOrderId = self::validateExternalOrderId($externalOrderId, 200, false);

        $response = $this->executeSignedRequest('POST', '/v1/refunds', '', [
            'invoice_id'        => $cleanInvoiceId,
            'mode'              => $mode,
            'external_order_id' => $cleanExternalOrderId,
        ]);
        $this->validateRefundResponse($response, null, $cleanInvoiceId);

        return $response;
    }

    /**
     * Fetch a refund by withdrawal ID (wdr_*) via signed GET /v1/refunds/{refundId} (Payment key pk_*).
     *
     * @return array<string, mixed>
     * @throws InvalidArgumentException|PaymosApiException
     */
    public function getRefund(string $refundId): array
    {
        $cleanId = PaymosCatalog::validateWithdrawalId($refundId);
        $response = $this->executeSignedRequest('GET', '/v1/refunds/' . $cleanId);
        $this->validateRefundResponse($response, $cleanId, null);

        return $response;
    }

    /**
     * List refunds via signed GET /v1/refunds (Payment key pk_*).
     *
     * @param array<string, mixed> $filters
     * @return array<string, mixed>
     * @throws InvalidArgumentException|PaymosApiException
     */
    public function listRefunds(array $filters = []): array
    {
        $allowed = [
            'invoice_id'   => true,
            'status'       => true,
            'created_from' => true,
            'created_to'   => true,
            'cursor'       => true,
            'limit'        => true,
        ];
        self::assertAllowedKeys($filters, $allowed, 'listRefunds');

        $query = [];
        if (array_key_exists('invoice_id', $filters) && $filters['invoice_id'] !== null) {
            if (!is_string($filters['invoice_id'])) {
                throw new InvalidArgumentException('invoice_id filter must be a string.');
            }
            $query['invoice_id'] = PaymosCatalog::validateInvoiceId($filters['invoice_id']);
        }
        if (array_key_exists('status', $filters) && $filters['status'] !== null) {
            $query['status'] = self::validateUniqueEnumFilter(
                $filters['status'],
                PaymosCatalog::WITHDRAWAL_STATUSES,
                'status'
            );
        }
        [$createdFrom, $createdTo] = self::validateUnixRangeFilter(
            $filters['created_from'] ?? null,
            $filters['created_to'] ?? null,
            true
        );
        if ($createdFrom !== null) {
            $query['created_from'] = $createdFrom;
        }
        if ($createdTo !== null) {
            $query['created_to'] = $createdTo;
        }
        self::applyCursorAndLimit($filters, $query);

        $response = $this->executeSignedRequest('GET', '/v1/refunds', $query);
        $this->validateListItems($response, fn(array $item) => $this->validateRefundResponse($item, null, null));

        return $response;
    }

    /**
     * Fetch merchant balances via signed GET /v1/balances (Payout key rk_* strictly enforced).
     * Canonical wire response is a top-level JSON array: [{"currency":"USDT","available":"250.50"}, ...].
     *
     * @return list<array<string, mixed>>
     * @throws InvalidArgumentException|PaymosApiException
     */
    public function getBalances(): array
    {
        $response = $this->executeSignedRequest('GET', '/v1/balances', '', null, true);
        if (!array_is_list($response)) {
            throw $this->invalidUpstreamPayload('Paymos GET /v1/balances response must be a JSON array.');
        }

        foreach ($response as $row) {
            if (!is_array($row) || array_is_list($row)) {
                throw $this->invalidUpstreamPayload('Each Paymos balance entry must be a JSON object.');
            }
            $this->assertResponseDataIntegrity($row);
            if (!isset($row['currency']) || !is_string($row['currency']) || trim($row['currency']) === '') {
                throw $this->invalidUpstreamPayload('Paymos balance entry missing valid currency string.');
            }
            if (
                !isset($row['available'])
                || !is_string($row['available'])
                || !PaymosCatalog::isValidNonNegativeDecimal($row['available'])
            ) {
                throw $this->invalidUpstreamPayload('Paymos balance entry available must be a canonical decimal string.');
            }
        }

        /** @var list<array<string, mixed>> $response */
        return $response;
    }

    /**
     * Create an outgoing withdrawal via signed POST /v1/withdrawals (Payout key rk_* strictly enforced).
     * Strictly uses Paymos's 11 withdrawal networks (rejects deposit-only NEAR and SUI)
     * and accepts ONLY destination_address, network, currency, amount, external_order_id.
     *
     * @param array<string, mixed> $params
     * @return array<string, mixed>
     * @throws InvalidArgumentException|PaymosApiException
     */
    public function createWithdrawal(array $params): array
    {
        $allowed = [
            'amount'              => true,
            'currency'            => true,
            'network'             => true,
            'destination_address' => true,
            'external_order_id'   => true,
        ];
        self::assertAllowedKeys($params, $allowed, 'createWithdrawal');

        if (!isset($params['currency']) || !is_string($params['currency']) || !PaymosCatalog::isCryptoCurrency($params['currency'])) {
            throw new InvalidArgumentException(
                'Withdrawal currency must be one of USDT, USDC, USD1, DAI, or XAUT.'
            );
        }
        $currency = $params['currency'];

        if (!isset($params['network']) || !is_string($params['network']) || !PaymosCatalog::isWithdrawalNetwork($params['network'])) {
            throw new InvalidArgumentException(
                'Withdrawal network must be one of Paymos\'s 11 supported withdrawal networks (NEAR and SUI are deposit-only).'
            );
        }
        $network = $params['network'];

        if (!in_array($currency, PaymosCatalog::tokensForNetwork($network), true)) {
            throw new InvalidArgumentException("Asset {$currency} is not supported on withdrawal network {$network}.");
        }

        if (!isset($params['amount']) || !is_string($params['amount'])) {
            throw new InvalidArgumentException('Withdrawal amount must be a canonical positive decimal string.');
        }
        $amount = PaymosCatalog::validateAmountForCurrency($params['amount'], $currency);

        if (!isset($params['destination_address']) || !is_string($params['destination_address'])) {
            throw new InvalidArgumentException('destination_address is required.');
        }
        $address = trim($params['destination_address']);
        if (
            $address === ''
            || strlen($address) > 256
            || PaymosRedactor::containsWhitespaceOrControl($address)
            || preg_match('/\A[\x21-\x7E]+\z/', $address) !== 1
            || PaymosRedactor::containsAnchoredSecretPrefix($address, false)
        ) {
            throw new InvalidArgumentException('destination_address must be 1..256 clean printable ASCII characters.');
        }

        if (!isset($params['external_order_id']) || !is_string($params['external_order_id'])) {
            throw new InvalidArgumentException('external_order_id is required for withdrawal idempotency.');
        }
        $externalOrderId = self::validateExternalOrderId($params['external_order_id'], 200, false);

        $payload = [
            'amount'              => $amount,
            'currency'            => $currency,
            'network'             => $network,
            'destination_address' => $address,
            'external_order_id'   => $externalOrderId,
        ];

        $response = $this->executeSignedRequest('POST', '/v1/withdrawals', '', $payload);
        $this->validateWithdrawalResponse($response, null);

        return $response;
    }

    /**
     * Fetch a withdrawal by ID (wdr_*) via signed GET /v1/withdrawals/{withdrawalId} (Payout key rk_* strictly enforced).
     *
     * @return array<string, mixed>
     * @throws InvalidArgumentException|PaymosApiException
     */
    public function getWithdrawal(string $withdrawalId): array
    {
        $cleanId = PaymosCatalog::validateWithdrawalId($withdrawalId);
        $response = $this->executeSignedRequest('GET', '/v1/withdrawals/' . $cleanId);
        $this->validateWithdrawalResponse($response, $cleanId);

        return $response;
    }

    /**
     * List withdrawals via signed GET /v1/withdrawals (Payout key rk_* strictly enforced).
     *
     * @param array<string, mixed> $filters
     * @return array<string, mixed>
     * @throws InvalidArgumentException|PaymosApiException
     */
    public function listWithdrawals(array $filters = []): array
    {
        $allowed = [
            'status'            => true,
            'external_order_id' => true,
            'created_from'      => true,
            'created_to'        => true,
            'cursor'            => true,
            'limit'             => true,
        ];
        self::assertAllowedKeys($filters, $allowed, 'listWithdrawals');

        $query = [];
        if (array_key_exists('status', $filters) && $filters['status'] !== null) {
            $query['status'] = self::validateUniqueEnumFilter(
                $filters['status'],
                PaymosCatalog::WITHDRAWAL_STATUSES,
                'status'
            );
        }
        if (array_key_exists('external_order_id', $filters) && $filters['external_order_id'] !== null) {
            if (!is_string($filters['external_order_id'])) {
                throw new InvalidArgumentException('external_order_id filter must be a string.');
            }
            $query['external_order_id'] = self::validateExternalOrderId($filters['external_order_id'], 200, false);
        }
        [$createdFrom, $createdTo] = self::validateUnixRangeFilter(
            $filters['created_from'] ?? null,
            $filters['created_to'] ?? null,
            false
        );
        if ($createdFrom !== null) {
            $query['created_from'] = $createdFrom;
        }
        if ($createdTo !== null) {
            $query['created_to'] = $createdTo;
        }
        self::applyCursorAndLimit($filters, $query);

        $response = $this->executeSignedRequest('GET', '/v1/withdrawals', $query);
        $this->validateListItems($response, fn(array $item) => $this->validateWithdrawalResponse($item, null));

        return $response;
    }

    /**
     * Cancel a pending withdrawal via signed POST /v1/withdrawals/{withdrawalId}/cancel (Payout key rk_* enforced).
     * Reason must be 1..500 UTF-16 code units.
     *
     * @return array<string, mixed>
     * @throws InvalidArgumentException|PaymosApiException
     */
    public function cancelWithdrawal(string $withdrawalId, string $reason): array
    {
        $cleanId = PaymosCatalog::validateWithdrawalId($withdrawalId);
        $trimmed = self::validateCancelReason($reason);

        $response = $this->executeSignedRequest('POST', '/v1/withdrawals/' . $cleanId . '/cancel', '', [
            'reason' => $trimmed,
        ]);
        $this->validateWithdrawalResponse($response, $cleanId);

        return $response;
    }

    /**
     * @return array<string, mixed>
     */
    public function __debugInfo(): array
    {
        return [
            'config'    => $this->config->__debugInfo(),
            'transport' => get_class($this->transport),
        ];
    }

    // -------------------------------------------------------------------------
    // Core Request Execution, Signing, Retry & Strict Response Parsing
    // -------------------------------------------------------------------------

    /**
     * @param array<string, mixed>|string $query
     * @param array<string, mixed>|null   $jsonPayload
     * @return array<int|string, mixed>
     * @throws InvalidArgumentException|PaymosApiException
     */
    private function executeSignedRequest(
        string $method,
        string $path,
        array|string $query = '',
        ?array $jsonPayload = null,
        bool $allowTopLevelList = false
    ): array {
        if ($this->config->apiKey === null || $this->config->apiSecret === null) {
            throw new InvalidArgumentException(
                'Paymos API credentials (apiKey and apiSecret) are required for signed Merchant API endpoints.'
            );
        }

        $upperMethod = strtoupper($method);
        $cleanPath = PaymosSigner::validateApiPath($path);
        $canonicalQuery = PaymosSigner::canonicalizeQuery($query);

        $rawBody = null;
        if ($jsonPayload !== null) {
            $rawBody = json_encode($jsonPayload, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        }

        $url = $this->config->baseUrl . $cleanPath . $canonicalQuery;
        $maxAttempts = 1 + $this->config->maxRetries;

        for ($attempt = 0; $attempt < $maxAttempts; $attempt++) {
            $timestamp = ($this->clock)();
            $signed = PaymosSigner::signRequest(
                $this->config->apiKey,
                $this->config->apiSecret,
                $timestamp,
                $upperMethod,
                $cleanPath,
                $canonicalQuery,
                $rawBody,
                $this->config->baseUrl,
                $this->config->allowLoopbackHttp
            );

            $headers = [
                'Accept'                                => 'application/json',
                'Accept-Encoding'                       => 'identity',
                'User-Agent'                            => PaymosCatalog::userAgent(),
                PaymosCatalog::AUTHORIZATION_HEADER     => $signed['authorization'],
                PaymosCatalog::REQUEST_TIMESTAMP_HEADER => $signed['timestamp'],
            ];
            if ($rawBody !== null && $rawBody !== '') {
                $headers['Content-Type'] = 'application/json; charset=utf-8';
            }

            try {
                $httpResponse = $this->transport->send(
                    $upperMethod,
                    $url,
                    $headers,
                    $rawBody,
                    $this->config->timeoutSeconds,
                    $this->config->allowLoopbackHttp,
                    PaymosCatalog::MAX_RESPONSE_BYTES
                );
            } catch (PaymosApiException $e) {
                $code = $e->getErrorCode();
                $canRetryTransport = in_array($upperMethod, self::IDEMPOTENT_METHODS, true)
                    && ($code === 'transport_error' || $code === 'request_timeout')
                    && ($attempt + 1 < $maxAttempts);

                if ($canRetryTransport) {
                    ($this->sleeper)($this->computeBackoffMs($attempt, null));
                    continue;
                }

                throw $e;
            }

            $status = $httpResponse->statusCode;
            if ($status >= 300 && $status <= 399) {
                throw new PaymosRedirectException($status);
            }

            if ($status === 429 && in_array($upperMethod, self::RATE_LIMIT_RETRY_METHODS, true) && ($attempt + 1 < $maxAttempts)) {
                $retryAfter = $this->parseRetryAfterSeconds($httpResponse->getHeader('Retry-After'));
                ($this->sleeper)($this->computeBackoffMs($attempt, $retryAfter));
                continue;
            }

            if ($status >= 500 && $status <= 599 && in_array($upperMethod, self::IDEMPOTENT_METHODS, true) && ($attempt + 1 < $maxAttempts)) {
                ($this->sleeper)($this->computeBackoffMs($attempt, null));
                continue;
            }

            return $this->decodeApiResponse($httpResponse, $allowTopLevelList);
        }

        throw new PaymosApiException(
            PaymosProblemDetails::create(502, 'transport_error', 'Paymos API request failed after retries.', 'Bad Gateway')
        );
    }

    /**
     * @return array<string, mixed>
     * @throws InvalidArgumentException|PaymosApiException
     */
    private function executeUnsignedRequest(string $method, string $path): array
    {
        $upperMethod = strtoupper($method);
        $cleanPath = PaymosSigner::validateApiPath($path);
        if (!PaymosSigner::isUnsignedRoute($cleanPath)) {
            throw new InvalidArgumentException('Only GET /v1/time may be invoked without HMAC-SHA256 signing.');
        }

        $url = $this->config->baseUrl . $cleanPath;
        $headers = [
            'Accept'          => 'application/json',
            'Accept-Encoding' => 'identity',
            'User-Agent'      => PaymosCatalog::userAgent(),
        ];

        $maxAttempts = 1 + $this->config->maxRetries;
        for ($attempt = 0; $attempt < $maxAttempts; $attempt++) {
            try {
                $httpResponse = $this->transport->send(
                    $upperMethod,
                    $url,
                    $headers,
                    null,
                    $this->config->timeoutSeconds,
                    $this->config->allowLoopbackHttp,
                    PaymosCatalog::MAX_RESPONSE_BYTES
                );
            } catch (PaymosApiException $e) {
                $code = $e->getErrorCode();
                if (($code === 'transport_error' || $code === 'request_timeout') && ($attempt + 1 < $maxAttempts)) {
                    ($this->sleeper)($this->computeBackoffMs($attempt, null));
                    continue;
                }

                throw $e;
            }

            $status = $httpResponse->statusCode;
            if ($status >= 300 && $status <= 399) {
                throw new PaymosRedirectException($status);
            }
            if ($status === 429 && ($attempt + 1 < $maxAttempts)) {
                $retryAfter = $this->parseRetryAfterSeconds($httpResponse->getHeader('Retry-After'));
                ($this->sleeper)($this->computeBackoffMs($attempt, $retryAfter));
                continue;
            }
            if ($status >= 500 && $status <= 599 && ($attempt + 1 < $maxAttempts)) {
                ($this->sleeper)($this->computeBackoffMs($attempt, null));
                continue;
            }

            /** @var array<string, mixed> $decoded */
            $decoded = $this->decodeApiResponse($httpResponse, false);

            return $decoded;
        }

        throw new PaymosApiException(
            PaymosProblemDetails::create(502, 'transport_error', 'Paymos API request failed after retries.', 'Bad Gateway')
        );
    }

    /**
     * @return array<int|string, mixed>
     * @throws PaymosApiException
     */
    private function decodeApiResponse(HttpResponse $httpResponse, bool $allowTopLevelList = false): array
    {
        $status = $httpResponse->statusCode;
        $rawBody = $httpResponse->body;

        if ($status >= 300 && $status <= 399) {
            throw new PaymosRedirectException($status);
        }

        if (strlen($rawBody) > PaymosCatalog::MAX_RESPONSE_BYTES) {
            throw new PaymosApiException(
                PaymosProblemDetails::create(
                    502,
                    'response_too_large',
                    'Paymos API response exceeded the 1 MiB safety limit.',
                    'Bad Gateway'
                )
            );
        }

        if ($status >= 400) {
            $retryAfter = $this->parseRetryAfterSeconds($httpResponse->getHeader('Retry-After'));
            $problem = PaymosProblemDetails::fromUpstream($status, $rawBody, $this->config->collectActiveSecrets());

            throw new PaymosApiException($problem, $retryAfter);
        }

        if ($status < 200 || $status >= 300) {
            throw new PaymosApiException(
                PaymosProblemDetails::create(
                    502,
                    'unexpected_status',
                    "Paymos API returned unexpected HTTP status {$status}.",
                    'Bad Gateway'
                )
            );
        }

        try {
            $parsed = PaymosWebhookVerifier::strictJsonDecode($rawBody, PaymosWebhookVerifier::MAX_JSON_DEPTH);
        } catch (RuntimeException) {
            throw new PaymosApiException(
                PaymosProblemDetails::create(
                    502,
                    'invalid_upstream_payload',
                    'Paymos API returned malformed JSON.',
                    'Bad Gateway'
                )
            );
        }

        if ($allowTopLevelList) {
            if ($parsed['is_object'] || !is_array($parsed['value']) || !array_is_list($parsed['value'])) {
                throw new PaymosApiException(
                    PaymosProblemDetails::create(
                        502,
                        'invalid_upstream_payload',
                        'Paymos API response must be a JSON array.',
                        'Bad Gateway'
                    )
                );
            }

            return $parsed['value'];
        }

        if (!$parsed['is_object'] || !is_array($parsed['value'])) {
            throw new PaymosApiException(
                PaymosProblemDetails::create(
                    502,
                    'invalid_upstream_payload',
                    'Paymos API response must be a JSON object.',
                    'Bad Gateway'
                )
            );
        }

        return $parsed['value'];
    }

    private function parseRetryAfterSeconds(?string $headerValue): ?int
    {
        if ($headerValue === null || trim($headerValue) === '') {
            return null;
        }
        $trimmed = trim($headerValue);
        if (preg_match('/\A(?:0|[1-9][0-9]{0,5})\z/', $trimmed) === 1) {
            return min((int) $trimmed, $this->config->maxRetryAfterSeconds);
        }

        $dt = DateTimeImmutable::createFromFormat(\DateTimeInterface::RFC7231, $trimmed);
        if ($dt === false) {
            return null;
        }
        $delta = $dt->getTimestamp() - ($this->clock)();
        if ($delta <= 0) {
            return 0;
        }

        return min($delta, $this->config->maxRetryAfterSeconds);
    }

    private function computeBackoffMs(int $attempt, ?int $retryAfterSeconds): int
    {
        if ($retryAfterSeconds !== null) {
            return max(0, $retryAfterSeconds * 1000);
        }

        return min(
            $this->config->maxRetryAfterSeconds * 1000,
            $this->config->baseRetryDelayMs * (1 << $attempt)
        );
    }

    // -------------------------------------------------------------------------
    // Response Contract Validators (Fail-Closed Against Wire Drift)
    // -------------------------------------------------------------------------

    /**
     * @param array<string, mixed> $payload
     * @throws PaymosApiException
     */
    private function validateInvoiceResponse(array $payload, ?string $expectedInvoiceId, bool $requirePaymentUrl): void
    {
        $this->assertResponseDataIntegrity($payload);

        $invoiceId = $payload['invoice_id'] ?? null;
        if (!is_string($invoiceId)) {
            throw $this->invalidUpstreamPayload('Paymos invoice response missing valid invoice_id.');
        }
        try {
            PaymosCatalog::validateInvoiceId($invoiceId);
        } catch (InvalidArgumentException) {
            throw $this->invalidUpstreamPayload('Paymos invoice response contained an invalid invoice_id.');
        }

        if ($expectedInvoiceId !== null && $invoiceId !== $expectedInvoiceId) {
            throw $this->invalidUpstreamPayload('Paymos invoice response invoice_id did not match requested invoice.');
        }

        $this->assertEnvironmentParity($payload, true);

        if (array_key_exists('payment_url', $payload) && $payload['payment_url'] !== null) {
            if (!is_string($payload['payment_url'])) {
                throw $this->invalidUpstreamPayload('Paymos invoice payment_url must be a string.');
            }
            try {
                PaymosCatalog::validateHostedCheckoutUrl($payload['payment_url'], $invoiceId);
            } catch (InvalidArgumentException) {
                throw $this->invalidUpstreamPayload(
                    'Paymos invoice payment_url failed Hosted Checkout allowlist or invoice_id binding validation.'
                );
            }
        } elseif ($requirePaymentUrl) {
            throw $this->invalidUpstreamPayload('Paymos createInvoice response missing required payment_url.');
        }

        if (array_key_exists('paid_late_at', $payload) && $payload['paid_late_at'] !== null) {
            if (!is_int($payload['paid_late_at']) || $payload['paid_late_at'] <= 0) {
                throw $this->invalidUpstreamPayload('Paymos invoice paid_late_at must be a positive Unix timestamp.');
            }
            if (
                array_key_exists('expires_at', $payload)
                && is_int($payload['expires_at'])
                && $payload['paid_late_at'] < $payload['expires_at']
            ) {
                throw $this->invalidUpstreamPayload('Paymos invoice paid_late_at must be >= expires_at.');
            }
        }
    }

    /**
     * @param array<string, mixed> $payload
     * @throws PaymosApiException
     */
    private function validatePaymentChannelResponse(array $payload, ?string $expectedChannelId): void
    {
        $this->assertResponseDataIntegrity($payload);

        $channelId = $payload['id'] ?? null;
        if (!is_string($channelId)) {
            throw $this->invalidUpstreamPayload('Paymos payment channel response missing valid id.');
        }
        try {
            PaymosCatalog::validatePaymentChannelId($channelId);
        } catch (InvalidArgumentException) {
            throw $this->invalidUpstreamPayload('Paymos payment channel id must start with "pc_".');
        }
        if ($expectedChannelId !== null && $channelId !== $expectedChannelId) {
            throw $this->invalidUpstreamPayload('Paymos payment channel response id did not match requested channel.');
        }

        $this->assertEnvironmentParity($payload, true);

        if (array_key_exists('networks', $payload) && is_array($payload['networks'])) {
            foreach ($payload['networks'] as $netEntry) {
                if (!is_array($netEntry) || array_is_list($netEntry)) {
                    throw $this->invalidUpstreamPayload('Payment channel network entry must be an object.');
                }
                $netStatus = $netEntry['status'] ?? null;
                if ($netStatus === 'provisioning') {
                    continue;
                }
                if (isset($netEntry['address']) && (!is_string($netEntry['address']) || trim($netEntry['address']) === '')) {
                    throw $this->invalidUpstreamPayload('Active payment channel network address must be a non-empty string.');
                }
            }
        }
    }

    /**
     * @param array<string, mixed> $payload
     * @throws PaymosApiException
     */
    private function validateDepositResponse(array $payload, ?string $expectedDepositId): void
    {
        $this->assertResponseDataIntegrity($payload);

        $depositId = $payload['id'] ?? null;
        if (!is_string($depositId)) {
            throw $this->invalidUpstreamPayload('Payment channel deposit response missing valid id.');
        }
        try {
            PaymosCatalog::validatePaymentChannelDepositId($depositId);
        } catch (InvalidArgumentException) {
            throw $this->invalidUpstreamPayload('Payment channel deposit id must start with "pcd_".');
        }
        if ($expectedDepositId !== null && $depositId !== $expectedDepositId) {
            throw $this->invalidUpstreamPayload('Payment channel deposit response id did not match requested deposit.');
        }

        $this->assertEnvironmentParity($payload, true);
    }

    /**
     * @param array<string, mixed> $payload
     * @throws PaymosApiException
     */
    private function validateRefundResponse(array $payload, ?string $expectedRefundId, ?string $expectedInvoiceId): void
    {
        $this->assertResponseDataIntegrity($payload);

        $refundId = $payload['withdrawal_id'] ?? null;
        if (!is_string($refundId)) {
            throw $this->invalidUpstreamPayload('Paymos refund response missing valid withdrawal_id.');
        }
        try {
            PaymosCatalog::validateWithdrawalId($refundId);
        } catch (InvalidArgumentException) {
            throw $this->invalidUpstreamPayload('Paymos refund withdrawal_id must start with "wdr_".');
        }
        if ($expectedRefundId !== null && $refundId !== $expectedRefundId) {
            throw $this->invalidUpstreamPayload('Paymos refund response withdrawal_id did not match requested refund.');
        }

        if ($expectedInvoiceId !== null) {
            $respInvoiceId = $payload['invoice_id'] ?? null;
            if (!is_string($respInvoiceId) || $respInvoiceId !== $expectedInvoiceId) {
                throw $this->invalidUpstreamPayload('Paymos createRefund response invoice_id did not match requested invoice.');
            }
        } elseif (isset($payload['invoice_id'])) {
            if (!is_string($payload['invoice_id'])) {
                throw $this->invalidUpstreamPayload('Paymos refund invoice_id must be a string.');
            }
            try {
                PaymosCatalog::validateInvoiceId($payload['invoice_id']);
            } catch (InvalidArgumentException) {
                throw $this->invalidUpstreamPayload('Paymos refund invoice_id must start with "inv_".');
            }
        }

        $this->assertEnvironmentParity($payload, true);

        if (array_key_exists('amount', $payload)) {
            if (!is_string($payload['amount']) || !PaymosCatalog::isValidNonNegativeDecimal($payload['amount'])) {
                throw $this->invalidUpstreamPayload('Refund amount must be a canonical decimal string up to 18 decimal places.');
            }
        }
    }

    /**
     * @param array<string, mixed> $payload
     * @throws PaymosApiException
     */
    private function validateWithdrawalResponse(array $payload, ?string $expectedWithdrawalId): void
    {
        $this->assertResponseDataIntegrity($payload);

        $withdrawalId = $payload['withdrawal_id'] ?? null;
        if (!is_string($withdrawalId)) {
            throw $this->invalidUpstreamPayload('Paymos withdrawal response missing valid withdrawal_id.');
        }
        try {
            PaymosCatalog::validateWithdrawalId($withdrawalId);
        } catch (InvalidArgumentException) {
            throw $this->invalidUpstreamPayload('Paymos withdrawal_id must start with "wdr_".');
        }
        if ($expectedWithdrawalId !== null && $withdrawalId !== $expectedWithdrawalId) {
            throw $this->invalidUpstreamPayload('Paymos withdrawal response withdrawal_id did not match requested withdrawal.');
        }

        $this->assertEnvironmentParity($payload, true);

        if (array_key_exists('amount', $payload)) {
            if (!is_string($payload['amount']) || !PaymosCatalog::isValidNonNegativeDecimal($payload['amount'])) {
                throw $this->invalidUpstreamPayload('Withdrawal amount must be a canonical decimal string.');
            }
        }
    }

    /**
     * Fail closed whenever a paginated response is missing `items`, `items` is not a list,
     * or any element in `items` is not a JSON object.
     *
     * @param array<string, mixed>                 $response
     * @param callable(array<string, mixed>): void $itemValidator
     * @throws PaymosApiException
     */
    private function validateListItems(array $response, callable $itemValidator): void
    {
        $this->assertResponseDataIntegrity($response);
        if (!array_key_exists('items', $response) || !is_array($response['items']) || !array_is_list($response['items'])) {
            throw $this->invalidUpstreamPayload('Paymos list response must contain an "items" JSON array.');
        }

        foreach ($response['items'] as $item) {
            if (!is_array($item) || array_is_list($item)) {
                throw $this->invalidUpstreamPayload('Each element in Paymos list "items" must be a JSON object.');
            }
            $itemValidator($item);
        }
    }

    /**
     * @param array<string, mixed> $payload
     * @throws PaymosApiException
     */
    private function assertResponseDataIntegrity(array $payload): void
    {
        try {
            PaymosWebhookVerifier::assertStringMonetaryFields($payload, 0);
            PaymosWebhookVerifier::assertNumericFeePercentFields($payload, 0);
        } catch (WebhookVerificationException) {
            throw $this->invalidUpstreamPayload('Paymos API response violated monetary string or numeric fee contract.');
        }
    }

    /**
     * @param array<string, mixed> $payload
     * @throws PaymosApiException
     */
    private function assertEnvironmentParity(array $payload, bool $requireIsTest): void
    {
        if (!array_key_exists('is_test', $payload)) {
            if ($requireIsTest) {
                throw $this->invalidUpstreamPayload('Paymos API response missing required boolean is_test.');
            }

            return;
        }
        if (!is_bool($payload['is_test'])) {
            throw $this->invalidUpstreamPayload('Paymos API response is_test must be a strict boolean.');
        }

        $meta = $this->config->getKeyMetadata();
        if ($meta !== null) {
            $expectSandbox = ($meta['environment'] === 'sandbox');
            if ($payload['is_test'] !== $expectSandbox) {
                throw $this->invalidUpstreamPayload('Paymos API response is_test did not match API key environment.');
            }
        }
    }

    private function invalidUpstreamPayload(string $detail): PaymosApiException
    {
        return new PaymosApiException(
            PaymosProblemDetails::create(502, 'invalid_upstream_payload', $detail, 'Bad Gateway')
        );
    }

    // -------------------------------------------------------------------------
    // Request Input Validators
    // -------------------------------------------------------------------------

    /**
     * @param array<string, mixed> $params
     * @param array<string, true>  $allowed
     * @throws InvalidArgumentException
     */
    private static function assertAllowedKeys(array $params, array $allowed, string $methodName): void
    {
        foreach (array_keys($params) as $key) {
            if (!is_string($key) || !isset($allowed[$key])) {
                throw new InvalidArgumentException(
                    "Unsupported {$methodName} parameter: " . (is_string($key) ? $key : (string) $key)
                );
            }
        }
    }

    /**
     * @throws InvalidArgumentException
     */
    private static function validateCancelReason(string $reason): string
    {
        $trimmed = trim($reason);
        $utf16Len = PaymosRedactor::utf16CodeUnitLength($trimmed);
        if (
            $trimmed === ''
            || $utf16Len < 1
            || $utf16Len > 500
            || PaymosRedactor::containsControlChar($trimmed)
            || PaymosRedactor::containsAnchoredSecretPrefix($trimmed, false)
        ) {
            throw new InvalidArgumentException(
                'Cancel reason must be 1..500 UTF-16 code units without control characters or Paymos credentials.'
            );
        }

        return $trimmed;
    }

    /**
     * Validate external_order_id with strict case-sensitive ordinal wgt_ ban when $forbidWidgetPrefix is true.
     *
     * @throws InvalidArgumentException
     */
    private static function validateExternalOrderId(string $value, int $maxLen, bool $forbidWidgetPrefix): string
    {
        if (
            $value === ''
            || $value !== trim($value)
            || PaymosRedactor::hasOuterWhitespace($value)
            || PaymosRedactor::utf8Length($value) > $maxLen
            || PaymosRedactor::containsControlChar($value)
            || PaymosRedactor::containsFormatChar($value)
        ) {
            throw new InvalidArgumentException("external_order_id must be 1..{$maxLen} trimmed characters without controls.");
        }
        if ($forbidWidgetPrefix && str_starts_with($value, 'wgt_')) {
            throw new InvalidArgumentException('Invoice external_order_id must never start with the reserved "wgt_" prefix.');
        }
        if (PaymosRedactor::containsAnchoredSecretPrefix($value, false)) {
            throw new InvalidArgumentException('external_order_id must not contain Paymos API or webhook keys.');
        }

        return $value;
    }

    /**
     * @throws InvalidArgumentException
     */
    private static function validateChannelExternalId(string $externalId): string
    {
        $trimmed = trim($externalId);
        if (
            $trimmed === ''
            || $trimmed !== $externalId
            || PaymosRedactor::hasOuterWhitespace($trimmed)
            || PaymosRedactor::utf8Length($trimmed) > 128
            || PaymosRedactor::containsControlChar($trimmed)
            || PaymosRedactor::containsFormatChar($trimmed)
            || PaymosRedactor::containsAnchoredSecretPrefix($trimmed, false)
        ) {
            throw new InvalidArgumentException('external_id must be 1..128 clean trimmed characters.');
        }

        return $trimmed;
    }

    /**
     * Validate invoice products[] line items:
     * - 1..50 items; allowlisted keys title, description, quantity, unit_amount
     * - title: 1..200 UTF-8 chars, single-line, no controls/secrets
     * - description: optional (null or whitespace-only omitted), multiline (\r/\n allowed) 1..2000 UTF-8 chars
     * - quantity: strict int >= 1
     * - unit_amount: canonical non-negative decimal string ("0"/"0.00" up to 18dp)
     *
     * @return list<array{title:string, description?:string, quantity:int, unit_amount:string}>
     * @throws InvalidArgumentException
     */
    private static function validateProducts(mixed $products): array
    {
        if (!is_array($products) || !array_is_list($products)) {
            throw new InvalidArgumentException('products must be a list of 1..50 product objects.');
        }
        $count = count($products);
        if ($count < 1 || $count > 50) {
            throw new InvalidArgumentException('products must contain between 1 and 50 items.');
        }

        $allowedKeys = [
            'title'       => true,
            'description' => true,
            'quantity'    => true,
            'unit_amount' => true,
        ];

        $normalized = [];
        foreach ($products as $idx => $item) {
            if (!is_array($item)) {
                throw new InvalidArgumentException("products[{$idx}] must be an associative array.");
            }
            foreach (array_keys($item) as $key) {
                if (!is_string($key) || !isset($allowedKeys[$key])) {
                    throw new InvalidArgumentException(
                        "products[{$idx}] contains unsupported key: " . (is_string($key) ? $key : (string) $key)
                    );
                }
            }
            if (!isset($item['title']) || !is_string($item['title'])) {
                throw new InvalidArgumentException("products[{$idx}].title is required and must be a string.");
            }
            $title = trim($item['title']);
            if (
                $title === ''
                || PaymosRedactor::utf8Length($title) > 200
                || PaymosRedactor::containsControlChar($title)
                || PaymosRedactor::containsFormatChar($title)
                || PaymosRedactor::containsAnchoredSecretPrefix($title, false)
            ) {
                throw new InvalidArgumentException("products[{$idx}].title must be 1..200 clean single-line characters.");
            }

            if (!isset($item['quantity']) || !is_int($item['quantity']) || $item['quantity'] < 1) {
                throw new InvalidArgumentException("products[{$idx}].quantity must be a strict integer >= 1.");
            }

            if (!isset($item['unit_amount']) || !is_string($item['unit_amount'])) {
                throw new InvalidArgumentException("products[{$idx}].unit_amount must be a canonical non-negative decimal string.");
            }
            $unitAmount = trim($item['unit_amount']);
            if (!PaymosCatalog::isValidNonNegativeDecimal($unitAmount)) {
                throw new InvalidArgumentException(
                    "products[{$idx}].unit_amount must be a canonical non-negative decimal string (up to 18 decimal places)."
                );
            }

            $entry = ['title' => $title];

            if (array_key_exists('description', $item) && $item['description'] !== null) {
                if (!is_string($item['description'])) {
                    throw new InvalidArgumentException("products[{$idx}].description must be a string or null.");
                }
                $descRaw = $item['description'];
                if (
                    preg_match('//u', $descRaw) !== 1
                    || self::containsDisallowedMultilineControl($descRaw)
                    || PaymosRedactor::containsAnchoredSecretPrefix($descRaw, false)
                ) {
                    throw new InvalidArgumentException(
                        "products[{$idx}].description contains disallowed control characters or credentials."
                    );
                }
                $desc = trim($descRaw);
                if ($desc !== '') {
                    if (PaymosRedactor::utf8Length($desc) > 2000) {
                        throw new InvalidArgumentException("products[{$idx}].description exceeds 2000 characters.");
                    }
                    $entry['description'] = $desc;
                }
            }

            $entry['quantity'] = $item['quantity'];
            $entry['unit_amount'] = $unitAmount;
            $normalized[] = $entry;
        }

        return $normalized;
    }

    /**
     * Permit LF (\n) and CR (\r) in multiline product descriptions while rejecting all other C0/DEL/C1 controls
     * and Unicode line/paragraph separators (U+2028/U+2029).
     */
    private static function containsDisallowedMultilineControl(string $value): bool
    {
        if (preg_match('/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/', $value) === 1) {
            return true;
        }

        return preg_match('/[\x{0080}-\x{009F}\x{2028}\x{2029}]/u', $value) === 1;
    }

    /**
     * @param list<string> $allowedValues
     * @return string|list<string>
     * @throws InvalidArgumentException
     */
    private static function validateUniqueEnumFilter(mixed $value, array $allowedValues, string $name): string|array
    {
        if (is_string($value)) {
            if (!in_array($value, $allowedValues, true)) {
                throw new InvalidArgumentException("Unsupported {$name} filter value: {$value}");
            }

            return $value;
        }
        if (!is_array($value) || !array_is_list($value) || $value === []) {
            throw new InvalidArgumentException("{$name} filter must be a valid string or non-empty list of unique strings.");
        }

        $seen = [];
        $out = [];
        foreach ($value as $item) {
            if (!is_string($item) || !in_array($item, $allowedValues, true)) {
                throw new InvalidArgumentException("Invalid {$name} filter item.");
            }
            if (isset($seen[$item])) {
                throw new InvalidArgumentException("Duplicate {$name} filter value rejected: {$item}");
            }
            $seen[$item] = true;
            $out[] = $item;
        }

        return $out;
    }

    /**
     * @throws InvalidArgumentException
     */
    private static function validateBoundedTimestamp(mixed $value, string $name): int
    {
        if (!is_int($value) || $value < 0 || $value > PaymosCatalog::MAX_CREATED_AT_TIMESTAMP) {
            throw new InvalidArgumentException(
                "{$name} must be an integer Unix timestamp between 0 and " . PaymosCatalog::MAX_CREATED_AT_TIMESTAMP . '.'
            );
        }

        return $value;
    }

    /**
     * Validate created_from / created_to bounds (0..253_402_300_799, strictly created_from < created_to).
     *
     * @return array{0:int|string|null, 1:int|string|null}
     * @throws InvalidArgumentException
     */
    private static function validateUnixRangeFilter(
        mixed $from,
        mixed $to,
        bool $allowRfc3339
    ): array {
        $fromOut = null;
        $fromEpoch = null;
        if ($from !== null) {
            if (is_int($from)) {
                $fromEpoch = self::validateBoundedTimestamp($from, 'created_from');
                $fromOut = $fromEpoch;
            } elseif ($allowRfc3339 && is_string($from)) {
                $fromEpoch = self::parseRfc3339Timestamp($from, 'created_from');
                $fromOut = $from;
            } else {
                throw new InvalidArgumentException('created_from must be a valid timestamp.');
            }
        }

        $toOut = null;
        $toEpoch = null;
        if ($to !== null) {
            if (is_int($to)) {
                $toEpoch = self::validateBoundedTimestamp($to, 'created_to');
                $toOut = $toEpoch;
            } elseif ($allowRfc3339 && is_string($to)) {
                $toEpoch = self::parseRfc3339Timestamp($to, 'created_to');
                $toOut = $to;
            } else {
                throw new InvalidArgumentException('created_to must be a valid timestamp.');
            }
        }

        if ($fromEpoch !== null && $toEpoch !== null && $fromEpoch >= $toEpoch) {
            throw new InvalidArgumentException('created_from must be strictly less than created_to.');
        }

        return [$fromOut, $toOut];
    }

    /**
     * @throws InvalidArgumentException
     */
    private static function parseRfc3339Timestamp(string $value, string $name): int
    {
        if (preg_match('/\A\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})\z/', $value) !== 1) {
            throw new InvalidArgumentException("{$name} must be a valid RFC 3339 timestamp.");
        }
        try {
            $dt = new DateTimeImmutable($value);
        } catch (\Throwable) {
            throw new InvalidArgumentException("{$name} must be a valid RFC 3339 timestamp.");
        }
        $ts = $dt->getTimestamp();
        if ($ts < 0 || $ts > PaymosCatalog::MAX_CREATED_AT_TIMESTAMP) {
            throw new InvalidArgumentException("{$name} is outside the permitted timestamp range.");
        }

        return $ts;
    }

    /**
     * @param array<string, mixed> $filters
     * @param array<string, mixed> $query
     * @throws InvalidArgumentException
     */
    private static function applyCursorAndLimit(array $filters, array &$query): void
    {
        if (array_key_exists('cursor', $filters) && $filters['cursor'] !== null) {
            if (
                !is_string($filters['cursor'])
                || $filters['cursor'] === ''
                || strlen($filters['cursor']) > 512
                || PaymosRedactor::containsControlChar($filters['cursor'])
            ) {
                throw new InvalidArgumentException('cursor must be a non-empty control-free string up to 512 bytes.');
            }
            $query['cursor'] = $filters['cursor'];
        }
        if (array_key_exists('limit', $filters) && $filters['limit'] !== null) {
            if (!is_int($filters['limit']) || $filters['limit'] < 1 || $filters['limit'] > 100) {
                throw new InvalidArgumentException('limit must be an integer between 1 and 100.');
            }
            $query['limit'] = $filters['limit'];
        }
    }
}
