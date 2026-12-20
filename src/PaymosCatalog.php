<?php

declare(strict_types=1);

namespace Paymos\Flight;

use InvalidArgumentException;

/**
 * Canonical Paymos Merchant API v1 catalog, constants, exact signed chain IDs,
 * monotonic invoice transition guard, exact integer-string minor-unit formatter,
 * and strict Hosted Checkout URL builder/validator.
 *
 * Zero-drift alignment with Paymos Merchant API v1:
 * - Single shared API host (https://api.paymos.io) for Production and Sandbox
 * - 4 stablecoins (USDT, USDC, USD1, DAI; 2dp) strictly separate from gold-backed XAUT (6dp)
 * - 45 ISO 4217 fiat invoicing currencies (4x0dp, 2x3dp, 39x2dp)
 * - 13 mainnet deposit networks vs 11 withdrawal / Payment Channel networks (NEAR & SUI deposit-only)
 * - Exact signed chain_id map (TON=-239, TON_TESTNET=-3, SOL=-2, NEAR=-15, SUI=-21, plus EVM/Tron chain IDs)
 * - 9 canonical wire InvoiceStatus values + monotonic transition helper
 * - 18 canonical webhook event types
 * - 1.0% standard incoming processing fee (0.3% on request for high-volume merchants),
 *   0% Paymos withdrawal commission (disclosed subsidised network fee only)
 */
final class PaymosCatalog
{
    public const PACKAGE_VERSION = '1.0.0';
    public const USER_AGENT_PREFIX = 'paymos-flight/';

    /** Single canonical Merchant API v1 host shared by Production and Sandbox. */
    public const API_BASE_URL = 'https://api.paymos.io';

    /** Strict Hosted Checkout allowlist hosts and path prefixes. */
    public const CHECKOUT_HOSTS = [
        'checkout.paymos.io',
        'pay.paymos.io',
    ];
    public const CHECKOUT_INVOICE_PREFIX = 'https://checkout.paymos.io/invoice/';
    public const PAY_INVOICE_PREFIX = 'https://pay.paymos.io/i/';

    /** Canonical HTTP headers and auth scheme. */
    public const AUTHORIZATION_HEADER = 'Authorization';
    public const AUTHORIZATION_SCHEME = 'HMAC-SHA256';
    public const AUTHORIZATION_SCHEME_PREFIX = 'HMAC-SHA256 ';
    public const REQUEST_TIMESTAMP_HEADER = 'X-Request-Timestamp';
    public const WEBHOOK_SIGNATURE_HEADER = 'X-Webhook-Signature';

    /** RFC 9457 Problem Details constants. */
    public const PROBLEM_CONTENT_TYPE = 'application/problem+json; charset=utf-8';
    public const ERROR_CODES_DOCS_URL = 'https://paymos.io/docs/errors/codes';
    public const PROBLEM_TYPE_PREFIX = 'https://paymos.io/docs/errors/codes#';

    /** Operational defaults and limits. */
    public const MAX_RESPONSE_BYTES = 1048576; // 1 MiB
    public const MAX_WEBHOOK_BODY_BYTES = 1048576; // 1 MiB
    public const DEFAULT_WEBHOOK_TOLERANCE_SECONDS = 300;
    public const MIN_WEBHOOK_TOLERANCE_SECONDS = 0;
    public const MAX_WEBHOOK_TOLERANCE_SECONDS = 86400;
    public const MAX_UNIX_TIMESTAMP = 999999999999;
    public const MAX_CREATED_AT_TIMESTAMP = 253402300799; // 9999-12-31T23:59:59Z
    public const MAX_URL_LENGTH = 2048;
    public const DEFAULT_TIMEOUT_SECONDS = 15;
    public const MIN_TIMEOUT_SECONDS = 1;
    public const MAX_TIMEOUT_SECONDS = 120;
    public const DEFAULT_MAX_RETRIES = 2;
    public const MAX_RETRIES_LIMIT = 5;
    public const DEFAULT_BASE_RETRY_DELAY_MS = 150;

    /** Canonical fee percentages (decimal strings). */
    public const FEE_STANDARD_PERCENT = '1.0';
    public const FEE_ON_REQUEST_MIN_PERCENT = '0.3';
    public const WITHDRAWAL_COMMISSION_PERCENT = '0';

    /**
     * 4 supported stablecoins (2 invoice decimal places).
     *
     * @var list<string>
     */
    public const STABLECOINS = [
        'USDT',
        'USDC',
        'USD1',
        'DAI',
    ];

    /**
     * 1 supported gold-backed asset (6 invoice decimal places; strictly separate from stablecoins).
     *
     * @var list<string>
     */
    public const GOLD_BACKED_ASSETS = [
        'XAUT',
    ];

    /**
     * All 5 supported settlement crypto assets: 4 stablecoins (USDT, USDC, USD1, DAI) and gold-backed XAUT.
     *
     * @var list<string>
     */
    public const CRYPTO_CURRENCIES = [
        'USDT',
        'USDC',
        'USD1',
        'DAI',
        'XAUT',
    ];

    /** @var array<string, int> */
    public const CRYPTO_MINOR_UNITS = [
        'USDT' => 2,
        'USDC' => 2,
        'USD1' => 2,
        'DAI'  => 2,
        'XAUT' => 6,
    ];

    /**
     * 13 mainnet networks supported for incoming invoice deposits.
     *
     * @var list<string>
     */
    public const DEPOSIT_NETWORKS = [
        'TRC20',
        'ERC20',
        'BEP20',
        'POLYGON',
        'ARBITRUM',
        'OPTIMISM',
        'BASE',
        'TON',
        'AVAX',
        'SOL',
        'NEAR',
        'SUI',
        'PLASMA',
    ];

    /**
     * 11 mainnet networks supported for outgoing withdrawals and Payment Channels
     * (NEAR and SUI are deposit-only).
     *
     * @var list<string>
     */
    public const WITHDRAWAL_NETWORKS = [
        'TRC20',
        'ERC20',
        'BEP20',
        'POLYGON',
        'ARBITRUM',
        'OPTIMISM',
        'BASE',
        'TON',
        'AVAX',
        'SOL',
        'PLASMA',
    ];

    /** @var list<string> */
    public const PAYMENT_CHANNEL_NETWORKS = self::WITHDRAWAL_NETWORKS;

    /** @var list<string> */
    public const DEPOSIT_ONLY_NETWORKS = [
        'NEAR',
        'SUI',
    ];

    /**
     * Exact signed chain_id values for Paymos networks (including negative non-EVM IDs and TON_TESTNET).
     *
     * @var array<string, int>
     */
    public const NETWORK_CHAIN_IDS = [
        'TRC20'       => 728126428,
        'ERC20'       => 1,
        'BEP20'       => 56,
        'POLYGON'     => 137,
        'ARBITRUM'    => 42161,
        'OPTIMISM'    => 10,
        'BASE'        => 8453,
        'TON'         => -239,
        'TON_TESTNET' => -3,
        'AVAX'        => 43114,
        'SOL'         => -2,
        'NEAR'        => -15,
        'SUI'         => -21,
        'PLASMA'      => 9745,
    ];

    /**
     * Block explorer transaction URL prefixes per mainnet deposit network.
     *
     * @var array<string, string>
     */
    public const NETWORK_EXPLORER_TX_URLS = [
        'TRC20'    => 'https://tronscan.org/#/transaction/',
        'ERC20'    => 'https://etherscan.io/tx/',
        'BEP20'    => 'https://bscscan.com/tx/',
        'POLYGON'  => 'https://polygonscan.com/tx/',
        'ARBITRUM' => 'https://arbiscan.io/tx/',
        'OPTIMISM' => 'https://optimistic.etherscan.io/tx/',
        'BASE'     => 'https://basescan.org/tx/',
        'TON'      => 'https://tonviewer.com/transaction/',
        'AVAX'     => 'https://snowtrace.io/tx/',
        'SOL'      => 'https://solscan.io/tx/',
        'NEAR'     => 'https://nearblocks.io/txns/',
        'SUI'      => 'https://suiscan.xyz/mainnet/tx/',
        'PLASMA'   => 'https://plasmascan.to/tx/',
    ];

    /**
     * Canonical mainnet token acceptance matrix: network -> list of accepted token symbols.
     *
     * @var array<string, list<string>>
     */
    public const MAINNET_NETWORK_TOKENS = [
        'TRC20'    => ['USDT'],
        'ERC20'    => ['USDT', 'USDC', 'USD1', 'DAI', 'XAUT'],
        'BEP20'    => ['USDT', 'USDC'],
        'POLYGON'  => ['USDT', 'USDC'],
        'ARBITRUM' => ['USDT', 'USDC'],
        'OPTIMISM' => ['USDT', 'USDC'],
        'BASE'     => ['USDC'],
        'TON'      => ['USDT'],
        'AVAX'     => ['USDT', 'USDC'],
        'SOL'      => ['USDT', 'USDC', 'USD1'],
        'NEAR'     => ['USDT', 'USDC'],
        'SUI'      => ['USDC'],
        'PLASMA'   => ['USDT'],
    ];

    /**
     * Canonical mainnet contract addresses keyed by "{SYMBOL}:{NETWORK}".
     *
     * @var array<string, string>
     */
    public const MAINNET_TOKEN_CONTRACTS = [
        'USDT:TRC20'    => 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t',
        'USDT:BEP20'    => '0x55d398326f99059fF775485246999027B3197955',
        'USDT:ERC20'    => '0xdAC17F958D2ee523a2206206994597C13D831ec7',
        'USDT:POLYGON'  => '0xc2132D05D31c914a87C6611C10748AEb04B58e8F',
        'USDT:ARBITRUM' => '0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9',
        'USDT:OPTIMISM' => '0x94b008aA00579c1307B0EF2c499aD98a8ce58e58',
        'USDT:TON'      => '0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe',
        'USDT:AVAX'     => '0x9702230a8ea53601f5cd2dc00fdbc13d4df4a8c7',
        'USDT:SOL'      => 'Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB',
        'USDT:NEAR'     => 'usdt.tether-token.near',
        'USDT:PLASMA'   => '0xb8ce59fc3717ada4c02eadf9682a9e934f625ebb',
        'USDC:ERC20'    => '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48',
        'USDC:BASE'     => '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913',
        'USDC:ARBITRUM' => '0xaf88d065e77c8cC2239327C5EDb3A432268e5831',
        'USDC:OPTIMISM' => '0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85',
        'USDC:POLYGON'  => '0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359',
        'USDC:BEP20'    => '0x8AC76a51cc950d9822D68b83fE1Ad97B32Cd580d',
        'USDC:AVAX'     => '0xb97ef9ef8734c71904d8002f8b6bc66dd9c48a6e',
        'USDC:SOL'      => 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v',
        'USDC:NEAR'     => '17208628f84f5d6ad33f0da3bbbeb27ffcb398eac501a31bd6ad2011e36133a1',
        'USDC:SUI'      => '0xdba34672e30cb065b1f93e3ab55318768fd6fef66c15942c9f7cb846e2f900e7::usdc::USDC',
        'USD1:ERC20'    => '0x8d0d000ee44948fc98c9b98a4fa4921476f08b0d',
        'USD1:SOL'      => 'USD1ttGY1N17NEEHLmELoaybftRBUSErhqYiQzvEmuB',
        'DAI:ERC20'     => '0x6B175474E89094C44Da98b954EedeAC495271d0F',
        'XAUT:ERC20'    => '0x68749665ff8d2d112fa859aa293f07a622782f38',
    ];

    /**
     * On-chain token decimals keyed by "{SYMBOL}:{NETWORK}".
     *
     * @var array<string, int>
     */
    public const MAINNET_TOKEN_DECIMALS = [
        'USDT:TRC20'    => 6,
        'USDT:BEP20'    => 18,
        'USDT:ERC20'    => 6,
        'USDT:POLYGON'  => 6,
        'USDT:ARBITRUM' => 6,
        'USDT:OPTIMISM' => 6,
        'USDT:TON'      => 6,
        'USDT:AVAX'     => 6,
        'USDT:SOL'      => 6,
        'USDT:NEAR'     => 6,
        'USDT:PLASMA'   => 6,
        'USDC:ERC20'    => 6,
        'USDC:BASE'     => 6,
        'USDC:ARBITRUM' => 6,
        'USDC:OPTIMISM' => 6,
        'USDC:POLYGON'  => 6,
        'USDC:BEP20'    => 18,
        'USDC:AVAX'     => 6,
        'USDC:SOL'      => 6,
        'USDC:NEAR'     => 6,
        'USDC:SUI'      => 6,
        'USD1:ERC20'    => 18,
        'USD1:SOL'      => 6,
        'DAI:ERC20'     => 18,
        'XAUT:ERC20'    => 6,
    ];

    /**
     * Exact 45 ISO 4217 fiat invoicing currencies and their minor-unit decimal places:
     * 4 zero-decimal (CLP, JPY, KRW, VND), 2 three-decimal (BHD, KWD), and 39 two-decimal currencies.
     *
     * @var array<string, int>
     */
    public const FIAT_MINOR_UNITS = [
        // 0 decimal places (4)
        'CLP' => 0,
        'JPY' => 0,
        'KRW' => 0,
        'VND' => 0,
        // 3 decimal places (2)
        'BHD' => 3,
        'KWD' => 3,
        // 2 decimal places (39)
        'USD' => 2,
        'EUR' => 2,
        'GBP' => 2,
        'CHF' => 2,
        'CAD' => 2,
        'AUD' => 2,
        'NZD' => 2,
        'PLN' => 2,
        'CZK' => 2,
        'DKK' => 2,
        'SEK' => 2,
        'NOK' => 2,
        'HUF' => 2,
        'RUB' => 2,
        'UAH' => 2,
        'GEL' => 2,
        'CNY' => 2,
        'HKD' => 2,
        'INR' => 2,
        'IDR' => 2,
        'MYR' => 2,
        'PHP' => 2,
        'THB' => 2,
        'PKR' => 2,
        'SGD' => 2,
        'BRL' => 2,
        'MXN' => 2,
        'ARS' => 2,
        'TRY' => 2,
        'AED' => 2,
        'ILS' => 2,
        'NGN' => 2,
        'ZAR' => 2,
        'BDT' => 2,
        'BMD' => 2,
        'LKR' => 2,
        'MMK' => 2,
        'SAR' => 2,
        'TWD' => 2,
    ];

    /**
     * All 9 exact wire InvoiceStatus values.
     *
     * @var list<string>
     */
    public const INVOICE_STATUSES = [
        'awaiting_client',
        'awaiting_payment',
        'confirming',
        'underpaid_waiting',
        'paid',
        'paid_over',
        'underpaid',
        'expired',
        'cancelled',
    ];

    /** @var array<string, string> */
    public const INVOICE_STATUS_CATEGORIES = [
        'awaiting_client'   => 'open',
        'awaiting_payment'  => 'open',
        'confirming'        => 'open',
        'underpaid_waiting' => 'open',
        'paid'              => 'settled',
        'paid_over'         => 'settled',
        'underpaid'         => 'failed',
        'expired'           => 'failed',
        'cancelled'         => 'failed',
    ];

    /** @var list<string> */
    public const OPEN_INVOICE_STATUSES = [
        'awaiting_client',
        'awaiting_payment',
        'confirming',
        'underpaid_waiting',
    ];

    /** @var list<string> */
    public const SETTLED_INVOICE_STATUSES = [
        'paid',
        'paid_over',
    ];

    /** @var list<string> */
    public const FAILED_INVOICE_STATUSES = [
        'underpaid',
        'expired',
        'cancelled',
    ];

    /** @var list<string> */
    public const TERMINAL_INVOICE_STATUSES = [
        'paid',
        'paid_over',
        'underpaid',
        'expired',
        'cancelled',
    ];

    /** @var list<string> */
    public const WITHDRAWAL_STATUSES = [
        'created',
        'signed',
        'completed',
        'failed',
        'cancelled',
        'pending_review',
        'cancelling',
    ];

    /** @var list<string> */
    public const TERMINAL_WITHDRAWAL_STATUSES = [
        'completed',
        'failed',
        'cancelled',
    ];

    /** @var list<string> */
    public const PAYMENT_CHANNEL_STATUSES = [
        'active',
        'blocked',
        'provisioning',
    ];

    /** @var list<string> */
    public const PAYMENT_CHANNEL_DEPOSIT_STATUSES = [
        'confirming',
        'reorged',
        'confirmed',
    ];

    /**
     * Explicit InvoiceStatus transition map matching Invoice.cs domain rules:
     * - awaiting_client -> awaiting_payment | expired | cancelled (never directly to paid/confirming)
     * - awaiting_payment | confirming | underpaid_waiting -> open monotonic / bi-dir confirming<->underpaid_waiting
     *   or paid | paid_over | underpaid | expired (never cancelled once deposit terms are confirmed)
     * - terminal statuses -> idempotent same-status only
     *
     * @var array<string, list<string>>
     */
    private const ALLOWED_INVOICE_TRANSITIONS = [
        'awaiting_client'   => ['awaiting_client', 'awaiting_payment', 'expired', 'cancelled'],
        'awaiting_payment'  => ['awaiting_payment', 'confirming', 'underpaid_waiting', 'paid', 'paid_over', 'underpaid', 'expired'],
        'confirming'        => ['confirming', 'awaiting_payment', 'underpaid_waiting', 'paid', 'paid_over', 'underpaid', 'expired'],
        'underpaid_waiting' => ['underpaid_waiting', 'awaiting_payment', 'confirming', 'paid', 'paid_over', 'underpaid', 'expired'],
        'paid'              => ['paid'],
        'paid_over'         => ['paid_over'],
        'underpaid'         => ['underpaid'],
        'expired'           => ['expired'],
        'cancelled'         => ['cancelled'],
    ];

    /** @var list<string> */
    public const INVOICE_WEBHOOK_EVENTS = [
        'invoice.awaiting_payment',
        'invoice.confirming',
        'invoice.underpaid_waiting',
        'invoice.paid',
        'invoice.paid_over',
        'invoice.underpaid',
        'invoice.expired',
        'invoice.cancelled',
        'invoice.paid_late',
    ];

    /** @var list<string> */
    public const PAYMENT_CHANNEL_WEBHOOK_EVENTS = [
        'payment_channel.deposit.confirming',
        'payment_channel.deposit.confirmed',
        'payment_channel.deposit.reorged',
    ];

    /** @var list<string> */
    public const WITHDRAWAL_WEBHOOK_EVENTS = [
        'withdrawal.created',
        'withdrawal.processing',
        'withdrawal.completed',
        'withdrawal.failed',
        'withdrawal.cancelled',
        'withdrawal.completion_rewound',
    ];

    /**
     * All 18 canonical Paymos webhook event types.
     *
     * @var list<string>
     */
    public const WEBHOOK_EVENTS = [
        // Invoice (9)
        'invoice.awaiting_payment',
        'invoice.confirming',
        'invoice.underpaid_waiting',
        'invoice.paid',
        'invoice.paid_over',
        'invoice.underpaid',
        'invoice.expired',
        'invoice.cancelled',
        'invoice.paid_late',
        // Payment channel (3)
        'payment_channel.deposit.confirming',
        'payment_channel.deposit.confirmed',
        'payment_channel.deposit.reorged',
        // Withdrawal (6; invoice refunds emit withdrawal.* with data.type = "refund")
        'withdrawal.created',
        'withdrawal.processing',
        'withdrawal.completed',
        'withdrawal.failed',
        'withdrawal.cancelled',
        'withdrawal.completion_rewound',
    ];

    /** @var list<string> */
    public const REFUND_MODES = [
        'full',
        'overpayment',
    ];

    /** @var list<string> */
    public const REFUND_FORBIDDEN_FIELDS = [
        'amount',
        'currency',
        'network',
        'destination_address',
        'address',
        'parts',
    ];

    /** @var array<int, string> */
    public const HTTP_ERROR_CATEGORIES = [
        400 => 'validation',
        401 => 'authentication',
        403 => 'permission',
        404 => 'not_found',
        409 => 'conflict',
        410 => 'gone',
        429 => 'rate_limit',
        500 => 'server',
        503 => 'unavailable',
    ];

    /** @var array<int, string> */
    public const HTTP_STATUS_TITLES = [
        400 => 'Bad Request',
        401 => 'Unauthorized',
        403 => 'Forbidden',
        404 => 'Not Found',
        405 => 'Method Not Allowed',
        409 => 'Conflict',
        410 => 'Gone',
        413 => 'Payload Too Large',
        415 => 'Unsupported Media Type',
        422 => 'Unprocessable Content',
        429 => 'Too Many Requests',
        500 => 'Internal Server Error',
        502 => 'Bad Gateway',
        503 => 'Service Unavailable',
        504 => 'Gateway Timeout',
    ];

    private const CHECKOUT_URL_RE = '/\Ahttps:\/\/(?:checkout\.paymos\.io\/invoice|pay\.paymos\.io\/i)\/([A-Za-z0-9_-]{1,128})\z/';
    private const RESOURCE_ID_RE = '/\A[A-Za-z0-9_-]{1,128}\z/';
    private const PREFIXED_PROJECT_ID_RE = '/\Aprj_[A-Za-z0-9_-]{1,124}\z/';
    private const PREFIXED_INVOICE_ID_RE = '/\Ainv_[A-Za-z0-9_-]{1,124}\z/';
    private const PREFIXED_PAYMENT_CHANNEL_ID_RE = '/\Apc_[A-Za-z0-9_-]{1,125}\z/';
    private const PREFIXED_PAYMENT_CHANNEL_DEPOSIT_ID_RE = '/\Apcd_[A-Za-z0-9_-]{1,124}\z/';
    private const PREFIXED_WITHDRAWAL_ID_RE = '/\Awdr_[A-Za-z0-9_-]{1,124}\z/';
    private const NON_NEGATIVE_INT_RE = '/\A(?:0|[1-9][0-9]{0,37})\z/';
    private const NON_NEGATIVE_DECIMAL_RE = '/\A(?:0|[1-9][0-9]{0,19})(?:\.[0-9]{1,18})?\z/';

    public static function userAgent(): string
    {
        return self::USER_AGENT_PREFIX . self::PACKAGE_VERSION;
    }

    /**
     * @return list<string>
     */
    public static function fiatCurrencies(): array
    {
        return array_keys(self::FIAT_MINOR_UNITS);
    }

    /**
     * @return list<string>
     */
    public static function supportedCurrencies(): array
    {
        return array_merge(array_keys(self::FIAT_MINOR_UNITS), self::CRYPTO_CURRENCIES);
    }

    public static function isStablecoin(mixed $currency): bool
    {
        return is_string($currency) && in_array($currency, self::STABLECOINS, true);
    }

    public static function isGoldBackedAsset(mixed $currency): bool
    {
        return is_string($currency) && in_array($currency, self::GOLD_BACKED_ASSETS, true);
    }

    public static function isCryptoCurrency(mixed $currency): bool
    {
        return is_string($currency) && in_array($currency, self::CRYPTO_CURRENCIES, true);
    }

    public static function isFiatCurrency(mixed $currency): bool
    {
        return is_string($currency) && array_key_exists($currency, self::FIAT_MINOR_UNITS);
    }

    public static function isSupportedCurrency(mixed $currency): bool
    {
        return self::isFiatCurrency($currency) || self::isCryptoCurrency($currency);
    }

    public static function currencyMinorUnits(mixed $currency): ?int
    {
        if (!is_string($currency)) {
            return null;
        }
        if (array_key_exists($currency, self::FIAT_MINOR_UNITS)) {
            return self::FIAT_MINOR_UNITS[$currency];
        }
        if (array_key_exists($currency, self::CRYPTO_MINOR_UNITS)) {
            return self::CRYPTO_MINOR_UNITS[$currency];
        }

        return null;
    }

    public static function assetKind(mixed $currency): string
    {
        if (self::isStablecoin($currency)) {
            return 'stablecoin';
        }
        if (self::isGoldBackedAsset($currency)) {
            return 'gold_backed';
        }
        if (self::isFiatCurrency($currency)) {
            return 'fiat';
        }

        return 'unknown';
    }

    public static function isDepositNetwork(mixed $network): bool
    {
        return is_string($network) && in_array($network, self::DEPOSIT_NETWORKS, true);
    }

    public static function isWithdrawalNetwork(mixed $network): bool
    {
        return is_string($network) && in_array($network, self::WITHDRAWAL_NETWORKS, true);
    }

    public static function isPaymentChannelNetwork(mixed $network): bool
    {
        return self::isWithdrawalNetwork($network);
    }

    public static function isDepositOnlyNetwork(mixed $network): bool
    {
        return is_string($network) && in_array($network, self::DEPOSIT_ONLY_NETWORKS, true);
    }

    public static function chainIdForNetwork(string $network): ?int
    {
        return self::NETWORK_CHAIN_IDS[$network] ?? null;
    }

    public static function explorerTxBaseUrl(string $network): ?string
    {
        return self::NETWORK_EXPLORER_TX_URLS[$network] ?? null;
    }

    /**
     * Return accepted token symbols on $network, or [] if unknown.
     *
     * @return list<string>
     */
    public static function tokensForNetwork(string $network): array
    {
        return self::MAINNET_NETWORK_TOKENS[$network] ?? [];
    }

    /**
     * Return networks supporting crypto asset $symbol (filtered to 11 withdrawal/channel rails if $withdrawalOnly).
     *
     * @return list<string>
     */
    public static function networksForCryptoAsset(string $symbol, bool $withdrawalOnly = false): array
    {
        $pool = $withdrawalOnly ? self::WITHDRAWAL_NETWORKS : self::DEPOSIT_NETWORKS;
        $result = [];
        foreach ($pool as $network) {
            $tokens = self::MAINNET_NETWORK_TOKENS[$network] ?? [];
            if (in_array($symbol, $tokens, true)) {
                $result[] = $network;
            }
        }

        return $result;
    }

    public static function tokenContractAddress(string $symbol, string $network): ?string
    {
        return self::MAINNET_TOKEN_CONTRACTS[$symbol . ':' . $network] ?? null;
    }

    public static function tokenOnChainDecimals(string $symbol, string $network): ?int
    {
        return self::MAINNET_TOKEN_DECIMALS[$symbol . ':' . $network] ?? null;
    }

    public static function isInvoiceStatus(mixed $status): bool
    {
        return is_string($status) && in_array($status, self::INVOICE_STATUSES, true);
    }

    public static function invoiceStatusCategory(mixed $status): string
    {
        if (!is_string($status)) {
            return 'unknown';
        }

        return self::INVOICE_STATUS_CATEGORIES[$status] ?? 'unknown';
    }

    public static function isTerminalInvoiceStatus(mixed $status): bool
    {
        return is_string($status) && in_array($status, self::TERMINAL_INVOICE_STATUSES, true);
    }

    public static function isTerminalWithdrawalStatus(mixed $status): bool
    {
        return is_string($status) && in_array($status, self::TERMINAL_WITHDRAWAL_STATUSES, true);
    }

    /**
     * Strict InvoiceStatus transition guard matching Invoice.cs domain rules.
     */
    public static function canTransitionInvoiceStatus(?string $from, string $to): bool
    {
        if (!self::isInvoiceStatus($to)) {
            return false;
        }
        if ($from === null || $from === '') {
            return true;
        }
        if (!isset(self::ALLOWED_INVOICE_TRANSITIONS[$from])) {
            return false;
        }

        return in_array($to, self::ALLOWED_INVOICE_TRANSITIONS[$from], true);
    }

    public static function isWebhookEvent(mixed $eventType): bool
    {
        return is_string($eventType) && in_array($eventType, self::WEBHOOK_EVENTS, true);
    }

    public static function httpErrorCategory(int $status): ?string
    {
        return self::HTTP_ERROR_CATEGORIES[$status] ?? null;
    }

    public static function defaultStatusTitle(int $status): string
    {
        return self::HTTP_STATUS_TITLES[$status] ?? ($status >= 500 ? 'Internal Server Error' : 'Bad Request');
    }

    /**
     * Exact integer-string minor-unit formatter for any scale (0..18). Zero floating-point arithmetic.
     *
     * @throws InvalidArgumentException
     */
    public static function formatMinorDecimal(int|string $minorUnits, int $scale): string
    {
        if ($scale < 0 || $scale > 18) {
            throw new InvalidArgumentException('Decimal scale must be between 0 and 18.');
        }

        if (is_int($minorUnits)) {
            if ($minorUnits < 0) {
                throw new InvalidArgumentException('Minor unit amount must be non-negative.');
            }
            $digits = (string) $minorUnits;
        } else {
            if (preg_match(self::NON_NEGATIVE_INT_RE, $minorUnits) !== 1) {
                throw new InvalidArgumentException('Minor unit amount must be a canonical non-negative integer string.');
            }
            $digits = $minorUnits;
        }

        if ($scale === 0) {
            return $digits;
        }

        $padded = str_pad($digits, $scale + 1, '0', STR_PAD_LEFT);
        $splitAt = strlen($padded) - $scale;

        return substr($padded, 0, $splitAt) . '.' . substr($padded, $splitAt);
    }

    /**
     * Format an exact integer minor-unit amount for a supported Paymos currency (0/2/3/6 dp).
     * Never uses floating-point math.
     *
     * @throws InvalidArgumentException
     */
    public static function formatMinorAmount(int|string $minorUnits, string $currency): string
    {
        $scale = self::currencyMinorUnits($currency);
        if ($scale === null) {
            throw new InvalidArgumentException(
                'Unsupported currency: must be one of the 45 ISO 4217 fiats, 4 stablecoins (USDT, USDC, USD1, DAI), or gold-backed XAUT.'
            );
        }

        return self::formatMinorDecimal($minorUnits, $scale);
    }

    public static function isValidNonNegativeDecimal(mixed $value): bool
    {
        return is_string($value) && preg_match(self::NON_NEGATIVE_DECIMAL_RE, $value) === 1;
    }

    public static function isValidPositiveDecimal(mixed $value): bool
    {
        return self::isValidNonNegativeDecimal($value) && preg_match('/[1-9]/', (string) $value) === 1;
    }

    /**
     * Validate that a strictly positive decimal string respects exact currency minor-unit precision
     * (0dp for CLP/JPY/KRW/VND, 3dp for BHD/KWD, 2dp for 39 fiats & 4 stablecoins, 6dp for XAUT).
     *
     * @throws InvalidArgumentException
     */
    public static function validateAmountForCurrency(string $amount, string $currency): string
    {
        $minorUnits = self::currencyMinorUnits($currency);
        if ($minorUnits === null) {
            throw new InvalidArgumentException("Unsupported Paymos currency: {$currency}");
        }
        if (!self::isValidPositiveDecimal($amount)) {
            throw new InvalidArgumentException('Amount must be a strictly positive canonical decimal string.');
        }

        $dotPos = strpos($amount, '.');
        if ($dotPos !== false) {
            $fracLen = strlen($amount) - $dotPos - 1;
            if ($minorUnits === 0) {
                throw new InvalidArgumentException("Currency {$currency} does not allow fractional decimal places.");
            }
            if ($fracLen > $minorUnits) {
                throw new InvalidArgumentException(
                    "Amount exceeds {$minorUnits} decimal places for currency {$currency}."
                );
            }
        }

        return $amount;
    }

    /**
     * Strictly validate a Paymos resource ID (1..128 ASCII [A-Za-z0-9_-]) rejecting anchored credential prefixes.
     *
     * @throws InvalidArgumentException
     */
    public static function validateResourceId(string $id, string $label = 'id'): string
    {
        if (preg_match(self::RESOURCE_ID_RE, $id) !== 1) {
            throw new InvalidArgumentException(
                "{$label} must be 1 to 128 ASCII letters, digits, underscores, or hyphens."
            );
        }
        if (
            PaymosRedactor::containsAnchoredSecretPrefix($id)
            || PaymosRedactor::redactSecrets($id) !== $id
        ) {
            throw new InvalidArgumentException("{$label} must never contain Paymos API or webhook keys.");
        }

        return $id;
    }

    /**
     * @throws InvalidArgumentException
     */
    public static function validateInvoiceId(string $invoiceId): string
    {
        return self::validatePrefixedId($invoiceId, self::PREFIXED_INVOICE_ID_RE, 'invoice_id', 'inv_');
    }

    /**
     * @throws InvalidArgumentException
     */
    public static function validateProjectId(string $projectId): string
    {
        return self::validatePrefixedId($projectId, self::PREFIXED_PROJECT_ID_RE, 'project_id', 'prj_');
    }

    /**
     * @throws InvalidArgumentException
     */
    public static function validatePaymentChannelId(string $channelId): string
    {
        return self::validatePrefixedId($channelId, self::PREFIXED_PAYMENT_CHANNEL_ID_RE, 'payment_channel_id', 'pc_');
    }

    /**
     * @throws InvalidArgumentException
     */
    public static function validatePaymentChannelDepositId(string $depositId): string
    {
        return self::validatePrefixedId($depositId, self::PREFIXED_PAYMENT_CHANNEL_DEPOSIT_ID_RE, 'deposit_id', 'pcd_');
    }

    /**
     * @throws InvalidArgumentException
     */
    public static function validateWithdrawalId(string $withdrawalId): string
    {
        return self::validatePrefixedId($withdrawalId, self::PREFIXED_WITHDRAWAL_ID_RE, 'withdrawal_id', 'wdr_');
    }

    /**
     * @throws InvalidArgumentException
     */
    private static function validatePrefixedId(string $value, string $pattern, string $label, string $prefix): string
    {
        if (preg_match($pattern, $value) !== 1) {
            throw new InvalidArgumentException(
                "{$label} must start with \"{$prefix}\" followed by identifier characters (total <= 128)."
            );
        }
        if (
            PaymosRedactor::containsAnchoredSecretPrefix($value)
            || PaymosRedactor::redactSecrets($value) !== $value
        ) {
            throw new InvalidArgumentException("{$label} must never contain Paymos credentials.");
        }

        return $value;
    }

    /**
     * Strictly validate a Hosted Checkout URL against the exact Paymos allowlist:
     *   - https://checkout.paymos.io/invoice/{id}
     *   - https://pay.paymos.io/i/{id}
     *
     * When $expectedInvoiceId is provided, enforces that the URL path ID matches it verbatim.
     *
     * @throws InvalidArgumentException
     */
    public static function validateHostedCheckoutUrl(string $url, ?string $expectedInvoiceId = null): string
    {
        if ($url === '' || strlen($url) > self::MAX_URL_LENGTH) {
            throw new InvalidArgumentException(
                'Checkout payment_url must match https://checkout.paymos.io/invoice/{id} or https://pay.paymos.io/i/{id}.'
            );
        }
        if (preg_match('/\A[\x00-\x7F]*\z/', $url) !== 1 || PaymosRedactor::containsControlChar($url)) {
            throw new InvalidArgumentException('Checkout payment_url must be printable ASCII without controls.');
        }
        if (preg_match(self::CHECKOUT_URL_RE, $url, $matches) !== 1) {
            throw new InvalidArgumentException(
                'Checkout payment_url must strictly match https://checkout.paymos.io/invoice/{id} '
                . 'or https://pay.paymos.io/i/{id} with no query, fragment, port, userinfo, percent-encoding, or traversal.'
            );
        }

        self::validateInvoiceId($matches[1]);
        if ($expectedInvoiceId !== null && $matches[1] !== $expectedInvoiceId) {
            throw new InvalidArgumentException(
                'Checkout payment_url invoice identifier must match the invoice_id of the payload.'
            );
        }

        $parsed = parse_url($url);
        if (
            !is_array($parsed)
            || ($parsed['scheme'] ?? '') !== 'https'
            || !in_array((string) ($parsed['host'] ?? ''), self::CHECKOUT_HOSTS, true)
            || isset($parsed['user'], $parsed['pass'])
            || isset($parsed['user'])
            || isset($parsed['pass'])
            || isset($parsed['port'])
            || isset($parsed['query'])
            || isset($parsed['fragment'])
        ) {
            throw new InvalidArgumentException('Checkout payment_url failed structural Hosted Checkout validation.');
        }

        return $url;
    }

    public static function isValidHostedCheckoutUrl(string $url, ?string $expectedInvoiceId = null): bool
    {
        try {
            self::validateHostedCheckoutUrl($url, $expectedInvoiceId);

            return true;
        } catch (InvalidArgumentException) {
            return false;
        }
    }

    /**
     * Build a verified Hosted Checkout URL from a validated invoice ID.
     *
     * @throws InvalidArgumentException
     */
    public static function buildHostedCheckoutUrl(string $invoiceId, bool $short = false): string
    {
        $cleanId = self::validateInvoiceId($invoiceId);
        $prefix = $short ? self::PAY_INVOICE_PREFIX : self::CHECKOUT_INVOICE_PREFIX;

        return self::validateHostedCheckoutUrl($prefix . $cleanId);
    }
}
