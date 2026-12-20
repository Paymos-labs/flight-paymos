# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 1.0.x   | Yes       |

## Reporting a Vulnerability

If you discover a security vulnerability in `paymos/flight-paymos`, please report it responsibly by emailing **security@paymos.io** rather than opening a public GitHub issue.

Please include:

- A clear description of the issue and affected component
- Steps to reproduce or a minimal proof of concept
- Expected versus observed security behavior

We will acknowledge receipt promptly and coordinate remediation and disclosure with you.

## Security Architecture Highlights

- **Single Canonical API Origin:** `PaymosClient` and `PaymosSigner` lock Merchant API v1 requests to `https://api.paymos.io` unless explicit boolean `allowLoopbackHttp: true` is configured for local loopback testing, using canonical `Authorization: HMAC-SHA256 {api_key}:{base64_hmac_sha256}` and `X-Request-Timestamp` headers.
- **Hardened cURL Transport:** Enforces TLS 1.2+, certificate and hostname verification, disabled redirects (`CURLOPT_FOLLOWLOCATION = false` with fail-closed `PaymosRedirectException`), disabled environment proxy hijacking (`CURLOPT_PROXY = ''`), protocol pinning, `Accept-Encoding: identity`, and streaming `<= 1 MiB` response body truncation abort via `CURLOPT_WRITEFUNCTION`.
- **Fail-Closed FlightPHP v3 Webhook Middleware:** `PaymosWebhookMiddleware` enforces strict `POST` (rejecting method overrides with `405` + `Allow: POST`), `<= 1 MiB` body cap (`413` before `415`), `Content-Type: application/json` and identity `Content-Encoding` (`415`), duplicate/alias signature header rejection (`400`), constant-time dual-secret HMAC-SHA256 verification (`401` + `WWW-Authenticate`), optional `live`/`sandbox` environment pinning, and atomic replay protection (`409`) with automatic rollback on handler failure or `5xx`.
- **Linear-Time Secret & ANSI Redaction:** `PaymosRedactor` scrubs ANSI/C1 control sequences, Paymos credentials, auth headers, webhook signatures, and explicit secrets in single-pass O(N) time and bounded memory.
- **RFC 9457 Problem Details:** `PaymosProblemDetails` and `$app->paymosProblem()` emit strict `application/problem+json; charset=utf-8` responses with `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`, strict `type` URI allowlisting, and redacted `__debugInfo()`.
