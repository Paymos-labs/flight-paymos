# Changelog

All notable changes to `paymos/flight-paymos` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.0.1] - 2027-01-01

- fix(plugins): normalize LF contract SHA-256 across 38 plugins and dynamic POM JAR versions in 8 Java CIs

## [1.0.0] - 2026-12-20

### Added

- `Paymos\Flight\PaymosFlightPlugin`: FlightPHP v3 registration helper binding `$app->paymos()` / `$app->paymosClient()`, `$app->paymosVerifyWebhook()`, `$app->paymosProblem()`, and `PaymosFlightPlugin::mountWebhookRoute()` with automatic replay rollback on handler exception or `5xx`.
- `Paymos\Flight\PaymosWebhookMiddleware`: Native FlightPHP v3 route middleware (`before()` / `after()`) enforcing strict `POST` (`405` + `Allow: POST`, rejecting method overrides), `<= 1 MiB` body cap (`413` before `415`), `application/json` & identity `Content-Encoding` (`415`), duplicate/alias signature header rejection (`400`), constant-time dual-secret `X-Webhook-Signature` verification (`401`), optional `live`/`sandbox` environment verification, and replay deduplication (`409`).
- `Paymos\Flight\PaymosClient` and `Paymos\Flight\Http\CurlPaymosTransport`: Hardened Merchant API v1 client covering `getServerTime`, `createInvoice`, `getInvoice`, `listInvoices`, `cancelInvoice`, `createPaymentChannel`, `getPaymentChannel`, `listPaymentChannels`, `blockPaymentChannel`, `unblockPaymentChannel`, `listPaymentChannelDeposits`, `createRefund`, `getRefund`, `listRefunds`, `getBalances`, `createWithdrawal`, `getWithdrawal`, `listWithdrawals`, and `cancelWithdrawal`, with TLS 1.2+, redirect rejection, bounded streaming reader (`<= 1 MiB`), and `429 Retry-After` / `5xx` GET retries with fresh HMAC timestamps.
- `Paymos\Flight\Replay\InMemoryReplayStore` and `Paymos\Flight\Replay\FileReplayStore` (`0700` directory, atomic `flock`, TTL keyed by `<live|test>:<event_id>`).
- Pure-PHP Paymos core primitives (`PaymosCatalog`, `PaymosSigner`, `PaymosWebhookVerifier`, `PaymosProblemDetails`, `PaymosRedactor`) aligned with all 20 canonical SDK conformance vectors.
