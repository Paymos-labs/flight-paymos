# Paymos for FlightPHP v3 (`paymos/flight-paymos`)

Official [Paymos](https://paymos.io/) Merchant API v1 client and fail-closed HMAC-SHA256 webhook middleware plugin for **FlightPHP v3** (`flightphp/core` `^3.0`, PHP `^8.2`).

- **Zero extra runtime dependencies** — depends solely on `flightphp/core` `^3.0` (`ext-curl` suggested for the default hardened HTTP transport).
- **Single canonical API origin** — Production and Sandbox both target `https://api.paymos.io` with `Authorization: HMAC-SHA256 {api_key}:{base64_hmac_sha256}` and `X-Request-Timestamp`.
- **Full Merchant API v1 coverage** — Hosted Checkout invoices (45 ISO 4217 fiat currencies, 4 stablecoins `USDT`/`USDC`/`USD1`/`DAI`, and gold-backed `XAUT` across 13 deposit networks), multi-network Payment Channels & deposit feeds (11 networks), server-calculated Refunds, Balances, Withdrawals (11 networks), and unsigned Server Time (`GET /v1/time`).
- **Native FlightPHP v3 Webhook Middleware** — `before()` / `after()` middleware enforcing strict `POST`, `<= 1 MiB` body cap, `application/json` & `identity` encoding, duplicate/alias header rejection, constant-time dual-secret `X-Webhook-Signature` verification, atomic replay protection (`409 Conflict`) with automatic rollback on failure or `5xx`, and strict RFC 9457 `application/problem+json; charset=utf-8` responses.

## Installation

```bash
composer require paymos/flight-paymos
```

## Quick Start

### 1. Register Paymos with FlightPHP v3

```php
<?php

declare(strict_types=1);

use flight\Engine;
use Paymos\Flight\PaymosApiException;
use Paymos\Flight\PaymosConfig;
use Paymos\Flight\PaymosFlightPlugin;

$app = new Engine();

$config = new PaymosConfig(
    apiKey: getenv('PAYMOS_PAYMENT_KEY') ?: null,          // pk_live_* or pk_test_*
    apiSecret: getenv('PAYMOS_PAYMENT_SECRET') ?: null,    // sk_live_* or sk_test_*
    projectId: getenv('PAYMOS_PROJECT_ID') ?: null,        // prj_*
    webhookSecret: getenv('PAYMOS_WEBHOOK_SECRET') ?: null,
    previousWebhookSecret: getenv('PAYMOS_WEBHOOK_SECRET_PREV') ?: null,
    expectedWebhookEnvironment: 'live',                    // 'live', 'sandbox', or null
);

PaymosFlightPlugin::register($app, $config);

$app->route('POST /checkout', function () use ($app): void {
    try {
        $invoice = $app->paymos()->createInvoice([
            'amount'            => '49.90',
            'currency'          => 'USD',
            'external_order_id' => 'order-1042',
            'products'          => [
                [
                    'title'       => 'Pro Workspace Plan',
                    'description' => "Monthly seat license\nIncludes API access",
                    'quantity'    => 1,
                    'unit_amount' => '49.90',
                ],
            ],
        ]);

        $app->json([
            'invoice_id'  => $invoice['invoice_id'],
            'payment_url' => $invoice['payment_url'],
        ], 201);
    } catch (PaymosApiException $e) {
        // Emits scrubbed RFC 9457 application/problem+json; charset=utf-8
        $app->paymosProblem($e->getProblemDetails());
    }
});

$app->start();
```

### 2. Mount a Fail-Closed Webhook Endpoint (Flight v3 Middleware + Atomic Replay Store)

```php
<?php

declare(strict_types=1);

use flight\Engine;
use Paymos\Flight\PaymosFlightPlugin;
use Paymos\Flight\PaymosWebhookMiddleware;
use Paymos\Flight\Replay\FileReplayStore;

$replayStore = new FileReplayStore('/var/lib/app/paymos-replay');
$webhookMiddleware = PaymosWebhookMiddleware::fromConfig($app, $config, $replayStore);

// Option A: Convenience helper with automatic replay rollback on exception or 5xx
PaymosFlightPlugin::mountWebhookRoute(
    $app,
    '/webhooks/paymos',
    $webhookMiddleware,
    function (array $event, Engine $app): void {
        $eventType = $event['event_type'];
        $data = $event['data'];

        if ($eventType === 'invoice.paid' || $eventType === 'invoice.paid_over') {
            // Fulfill order using $data['invoice_id'] and $data['order']['external_id']
        }

        $app->json(['received' => true, 'event_id' => $event['event_id']], 200);
    }
);

// Option B: Attach directly to any Flight v3 route via ->addMiddleware()
$app->route('POST /webhooks/custom', function () use ($app): void {
    $event = $app->get(PaymosWebhookMiddleware::EVENT_VAR_KEY);
    $app->json(['received' => true, 'event_id' => $event['event_id']], 200);
})->addMiddleware($webhookMiddleware);
```

### 3. Payment Channels, Refunds, Balances & Withdrawals

```php
// Payment Channel (Payment key pk_*, strict 2-field payload)
$channel = $app->paymos()->createPaymentChannel('prj_example123', 'customer-42');
$deposits = $app->paymos()->listPaymentChannelDeposits([
    'payment_channel_id' => $channel['id'],
    'limit'              => 50,
]);

// Server-calculated Refund (Payment key pk_*, mode = 'full' or 'overpayment')
$refund = $app->paymos()->createRefund('inv_example123', 'full', 'refund-order-42');

// Payouts & Balances (dedicated Payout key rk_live_* / rk_test_*)
$payoutClient = new \Paymos\Flight\PaymosClient(new PaymosConfig(
    apiKey: getenv('PAYMOS_PAYOUT_KEY'),
    apiSecret: getenv('PAYMOS_PAYOUT_SECRET'),
));
$balances = $payoutClient->getBalances();
$withdrawal = $payoutClient->createWithdrawal([
    'amount'              => '25.00',
    'currency'            => 'USDT',
    'network'             => 'TRC20',
    'destination_address' => 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t',
    'external_order_id'   => 'payout-42',
]);
```

## Security & Protocol Guarantees

- **Strict API Origin Lock:** `PaymosClient` and `PaymosSigner` only send credentials to `https://api.paymos.io` unless explicit boolean `allowLoopbackHttp: true` is configured for local loopback testing (`127.0.0.1`, `localhost`, `[::1]`).
- **Role-Separated API Keys:** Payment keys (`pk_live_*` / `pk_test_*`) are enforced for invoices, payment channels, deposit feeds, and refunds; Payout keys (`rk_live_*` / `rk_test_*`) are enforced for balances and withdrawals; `GET /v1/time` is strictly unsigned.
- **Hardened cURL Transport:** Enforces TLS 1.2+, certificate & hostname verification, disabled redirects (`PaymosRedirectException`), disabled environment proxy hijacking, `Accept-Encoding: identity`, and streaming `<= 1 MiB` response truncation abort before buffering.
- **Constant-Time Webhook Verification:** Verifies `X-Webhook-Signature` (`t={unix},v1={64-lower-hex}`) over raw UTF-8 bytes before JSON parsing using `hash_equals()` across all `(secret, v1)` pairs with dual-secret rotation and `0..86400s` replay tolerance.
- **RFC 9457 Problem Details & O(N) Redaction:** Every error response uses `application/problem+json; charset=utf-8` with `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, and single-pass O(N) secret and ANSI/control scrubbing.

## Documentation & Links

- [Paymos](https://paymos.io/)
- [Paymos API Overview](https://paymos.io/docs/overview)
- [Webhook Verification Guide](https://paymos.io/docs/webhooks/verify)
- [Error Codes Reference](https://paymos.io/docs/errors/codes)

## License

MIT — see [LICENSE](LICENSE).
