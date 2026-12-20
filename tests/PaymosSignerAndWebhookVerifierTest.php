<?php

declare(strict_types=1);

namespace Paymos\Flight\Tests;

use InvalidArgumentException;
use Paymos\Flight\Http\CurlPaymosTransport;
use Paymos\Flight\PaymosApiException;
use Paymos\Flight\PaymosSigner;
use Paymos\Flight\PaymosWebhookVerifier;
use Paymos\Flight\WebhookVerificationException;
use PHPUnit\Framework\TestCase;

final class PaymosSignerAndWebhookVerifierTest extends TestCase
{
    public function testOriginLockAndKeyRoleEnforcement(): void
    {
        self::assertSame('https://api.paymos.io', PaymosSigner::validateApiBaseUrl());
        self::assertSame(
            'http://127.0.0.1:8080',
            PaymosSigner::validateApiBaseUrl('http://127.0.0.1:8080', true)
        );

        try {
            PaymosSigner::validateApiBaseUrl('http://127.0.0.1:8080', false);
            self::fail('Expected loopback HTTP without opt-in to fail');
        } catch (InvalidArgumentException) {
            $this->addToAssertionCount(1);
        }

        // Unsigned /v1/time must never be signed
        self::assertTrue(PaymosSigner::isUnsignedRoute('/v1/time'));
        try {
            PaymosSigner::signRequest('pk_test_abc', 'sk_test_xyz', 1700000000, 'GET', '/v1/time');
            self::fail('Expected GET /v1/time signing to fail');
        } catch (InvalidArgumentException) {
            $this->addToAssertionCount(1);
        }

        // Payment key rejected on payout routes, payout key rejected on payment routes
        try {
            PaymosSigner::signRequest('pk_test_abc', 'sk_test_xyz', 1700000000, 'GET', '/v1/balances');
            self::fail('Expected payment key on /v1/balances to fail');
        } catch (InvalidArgumentException) {
            $this->addToAssertionCount(1);
        }

        try {
            PaymosSigner::signRequest('rk_test_abc', 'sk_test_xyz', 1700000000, 'POST', '/v1/invoices', '', '{"a":"1"}');
            self::fail('Expected payout key on /v1/invoices to fail');
        } catch (InvalidArgumentException) {
            $this->addToAssertionCount(1);
        }

        $payoutSigned = PaymosSigner::signRequest('rk_test_abc', 'sk_test_xyz', 1700000000, 'GET', '/v1/balances');
        self::assertStringStartsWith('HMAC-SHA256 rk_test_abc:', $payoutSigned['authorization']);
    }

    public function testDualSecretRotationToleranceAndFailClosedEmptyPrimary(): void
    {
        $primary = implode('_', ['whsec', 'test', 'primary123']);
        $previous = implode('_', ['whsec', 'test', 'previous456']);
        $body = json_encode([
            'event_id'    => 'evt_rot_1',
            'event_type'  => 'invoice.paid',
            'version'     => 1,
            'occurred_at' => 1700000000,
            'data'        => [
                'invoice_id'          => 'inv_1',
                'is_test'             => true,
                'amount'              => '10.00',
                'applied_fee_percent' => 1.0,
            ],
        ], JSON_THROW_ON_ERROR);

        $headerPrev = PaymosWebhookVerifier::buildSignatureHeader($previous, 1700000000, $body);
        $detail = PaymosWebhookVerifier::verifyDetailed($body, $headerPrev, $primary, $previous, 0, 1700000000);
        self::assertTrue($detail['valid']);
        self::assertSame(1, $detail['matched_secret_index']);
        self::assertSame(0, $detail['skew_seconds']);

        // Empty primary secret MUST fail closed even when previousSecret matches
        $failEmpty = PaymosWebhookVerifier::verifyDetailed($body, $headerPrev, '', $previous, 300, 1700000000);
        self::assertFalse($failEmpty['valid']);
        self::assertSame('invalid_secret', $failEmpty['reason']);

        // Tolerance boundaries: 0 and 86400 valid; -1 and 86401 rejected
        self::assertTrue(PaymosWebhookVerifier::verify($body, $headerPrev, $primary, $previous, 86400, 1700086400));
        self::assertFalse(PaymosWebhookVerifier::verify($body, $headerPrev, $primary, $previous, 86401, 1700000000));
        self::assertFalse(PaymosWebhookVerifier::verify($body, $headerPrev, $primary, $previous, -1, 1700000000));
    }

    public function testPaidLateAndNumericFeePercentAndStringMonetaryValidation(): void
    {
        $secret = implode('_', ['whsec', 'test', 'paidlate99']);

        // Valid invoice.paid_late preserving expired + paid_late_at >= expires_at
        $validLate = json_encode([
            'event_id'    => 'evt_late_ok',
            'event_type'  => 'invoice.paid_late',
            'version'     => 1,
            'occurred_at' => 1700003600,
            'data'        => [
                'invoice_id'           => 'inv_late_1',
                'status'               => 'expired',
                'is_test'              => true,
                'created_at'           => 1700000000,
                'expires_at'           => 1700001800,
                'paid_late_at'         => 1700003600,
                'applied_fee_percent'  => 1.5,
                'customer_fee_percent' => 0,
                'payment'              => ['expected' => '10.00', 'paid' => '10.00'],
            ],
        ], JSON_THROW_ON_ERROR);

        $sigOk = PaymosWebhookVerifier::buildSignatureHeader($secret, 1700003600, $validLate);
        $decoded = PaymosWebhookVerifier::verifyAndDecode($validLate, $sigOk, $secret, null, 300, 1700003600, true, PaymosWebhookVerifier::MAX_BODY_BYTES, 'sandbox');
        self::assertSame('expired', $decoded['data']['status']);
        self::assertSame(1.5, $decoded['data']['applied_fee_percent']);
        self::assertSame(0, $decoded['data']['customer_fee_percent']);

        // Invalid invoice.paid_late: mutated status "paid"
        $badStatus = json_encode([
            'event_id'    => 'evt_late_bad_status',
            'event_type'  => 'invoice.paid_late',
            'version'     => 1,
            'occurred_at' => 1700003600,
            'data'        => [
                'invoice_id'   => 'inv_late_2',
                'status'       => 'paid',
                'expires_at'   => 1700001800,
                'paid_late_at' => 1700003600,
            ],
        ], JSON_THROW_ON_ERROR);
        $this->assertEnvelopeRejected($badStatus, $secret, 1700003600, 'invalid_paid_late_status');

        // Invalid invoice.paid_late: paid_late_at < expires_at
        $badTs = json_encode([
            'event_id'    => 'evt_late_bad_ts',
            'event_type'  => 'invoice.paid_late',
            'version'     => 1,
            'occurred_at' => 1700003600,
            'data'        => [
                'invoice_id'   => 'inv_late_3',
                'status'       => 'expired',
                'expires_at'   => 1700001800,
                'paid_late_at' => 1700001799,
            ],
        ], JSON_THROW_ON_ERROR);
        $this->assertEnvelopeRejected($badTs, $secret, 1700003600, 'invalid_paid_late_timestamp');

        // Invalid string applied_fee_percent (must be numeric int|float)
        $badFee = json_encode([
            'event_id'    => 'evt_bad_fee',
            'event_type'  => 'payment_channel.deposit.confirmed',
            'version'     => 1,
            'occurred_at' => 1700000000,
            'data'        => [
                'id'                  => 'pcd_1',
                'gross'               => '10.00',
                'applied_fee_percent' => '1.0',
            ],
        ], JSON_THROW_ON_ERROR);
        $this->assertEnvelopeRejected($badFee, $secret, 1700000000, 'invalid_fee_percent');

        // Invalid numeric monetary field
        $badMoney = json_encode([
            'event_id'    => 'evt_bad_money',
            'event_type'  => 'invoice.paid',
            'version'     => 1,
            'occurred_at' => 1700000000,
            'data'        => [
                'invoice_id' => 'inv_1',
                'amount'     => 10.5,
            ],
        ], JSON_THROW_ON_ERROR);
        $this->assertEnvelopeRejected($badMoney, $secret, 1700000000, 'invalid_payload');
    }

    public function testHttpFramingOrderAndHeaderAbuseRejection(): void
    {
        $secret = implode('_', ['whsec', 'test', 'framing99']);
        $body = '{"event_id":"evt_f1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","is_test":true}}';
        $sig = PaymosWebhookVerifier::buildSignatureHeader($secret, 1700000000, $body);

        // 413 MUST be checked BEFORE 415 (oversize + text/plain + gzip -> 413!)
        try {
            PaymosWebhookVerifier::verifyHttpRequest(
                'POST',
                [
                    'Content-Type'        => 'text/plain',
                    'Content-Encoding'    => 'gzip',
                    'X-Webhook-Signature' => $sig,
                ],
                str_repeat('x', PaymosWebhookVerifier::MAX_BODY_BYTES + 1),
                $secret,
                null,
                300,
                1700000000
            );
            self::fail('Expected 413');
        } catch (WebhookVerificationException $e) {
            self::assertSame(413, $e->getHttpStatus());
        }

        // Duplicate X-Webhook-Signature (comma-joined) -> 400
        try {
            PaymosWebhookVerifier::verifyHttpRequest(
                'POST',
                [
                    'Content-Type'        => 'application/json',
                    'X-Webhook-Signature' => $sig . ', ' . $sig,
                ],
                $body,
                $secret,
                null,
                300,
                1700000000
            );
            self::fail('Expected 400 on comma-joined duplicate signature');
        } catch (WebhookVerificationException $e) {
            self::assertSame(400, $e->getHttpStatus());
            self::assertSame('duplicate_signature_header', $e->getReasonCode());
        }

        // Forbidden alias header -> 400
        $aliasName = 'X-' . 'Paymos' . '-Signature';
        try {
            PaymosWebhookVerifier::verifyHttpRequest(
                'POST',
                [
                    'Content-Type'        => 'application/json',
                    'X-Webhook-Signature' => $sig,
                    $aliasName            => $sig,
                ],
                $body,
                $secret,
                null,
                300,
                1700000000
            );
            self::fail('Expected 400 on alias header');
        } catch (WebhookVerificationException $e) {
            self::assertSame(400, $e->getHttpStatus());
            self::assertSame('forbidden_header_alias', $e->getReasonCode());
        }
    }

    public function testWebhookCheckoutUrlValidationAndNonInvoiceRejection(): void
    {
        $secret = implode('_', ['whsec', 'test', 'checkouturl99']);

        // 1) Valid bound Hosted Checkout URL on invoice.* event succeeds
        $okInvoice = json_encode([
            'event_id'    => 'evt_url_ok',
            'event_type'  => 'invoice.paid',
            'version'     => 1,
            'occurred_at' => 1700000000,
            'data'        => [
                'invoice_id'  => 'inv_url_1',
                'is_test'     => true,
                'payment_url' => 'https://checkout.paymos.io/invoice/inv_url_1',
            ],
        ], JSON_THROW_ON_ERROR);
        $sigOk = PaymosWebhookVerifier::buildSignatureHeader($secret, 1700000000, $okInvoice);
        $decoded = PaymosWebhookVerifier::verifyAndDecode($okInvoice, $sigOk, $secret, null, 300, 1700000000, true);
        self::assertSame('https://checkout.paymos.io/invoice/inv_url_1', $decoded['data']['payment_url']);

        // 2) Untrusted host or mismatched invoice_id on invoice.* event fails closed (400 invalid_checkout_url)
        foreach ([
            ['payment_url' => 'https://evil.example/invoice/inv_url_1'],
            ['hosted_checkout_url' => 'https://checkout.paymos.io/invoice/inv_other'],
            ['checkout_url' => 'http://checkout.paymos.io/invoice/inv_url_1'],
        ] as $urlField) {
            $badInvoice = json_encode([
                'event_id'    => 'evt_url_bad',
                'event_type'  => 'invoice.paid',
                'version'     => 1,
                'occurred_at' => 1700000000,
                'data'        => array_merge(['invoice_id' => 'inv_url_1', 'is_test' => true], $urlField),
            ], JSON_THROW_ON_ERROR);
            $this->assertEnvelopeRejected($badInvoice, $secret, 1700000000, 'invalid_checkout_url');
        }

        // 3) Any checkout URL field on non-invoice event fails closed (400 unexpected_checkout_url)
        foreach (['withdrawal.completed', 'payment_channel.deposit.confirmed'] as $nonInvoiceType) {
            $badNonInvoice = json_encode([
                'event_id'    => 'evt_non_inv_url',
                'event_type'  => $nonInvoiceType,
                'version'     => 1,
                'occurred_at' => 1700000000,
                'data'        => [
                    'id'          => 'pcd_1',
                    'is_test'     => true,
                    'payment_url' => 'https://checkout.paymos.io/invoice/inv_url_1',
                ],
            ], JSON_THROW_ON_ERROR);
            $this->assertEnvelopeRejected($badNonInvoice, $secret, 1700000000, 'unexpected_checkout_url');
        }
    }

    public function testCurlTransportDirectUrlHeaderAndLimitHardening(): void
    {
        $transport = new CurlPaymosTransport();

        $badUrls = [
            'http://127.0.0.1:8080/v1/time#frag',
            'http://user:pass@127.0.0.1:8080/v1/time',
            'http://127.0.0.1:8080/v1/time\\evil',
            "http://127.0.0.1:8080/v1/time\r\nX-Injected: 1",
            'http://127.0.0.1:8080/v1/time bad',
            'http://127.0.0.1:8080/v1/../etc/passwd',
            'http://127.0.0.1:8080/v1/time?a=1&b=2#x',
        ];
        foreach ($badUrls as $badUrl) {
            try {
                $transport->send('GET', $badUrl, [], null, 5, true, 1024);
                self::fail("Expected PaymosApiException for URL: {$badUrl}");
            } catch (PaymosApiException) {
                $this->addToAssertionCount(1);
            }
        }

        // Invalid header name / control in header value
        foreach ([
            ['Bad Header' => 'ok'],
            ['X-Test' => "val\r\nInjected: 1"],
            ['' => 'ok'],
        ] as $badHeaders) {
            try {
                $transport->send('GET', 'http://127.0.0.1:8080/v1/time', $badHeaders, null, 5, true, 1024);
                self::fail('Expected PaymosApiException for invalid headers');
            } catch (PaymosApiException) {
                $this->addToAssertionCount(1);
            }
        }

        // maxResponseBytes < 1 rejected
        try {
            $transport->send('GET', 'http://127.0.0.1:8080/v1/time', [], null, 5, true, 0);
            self::fail('Expected PaymosApiException for maxResponseBytes=0');
        } catch (PaymosApiException) {
            $this->addToAssertionCount(1);
        }
    }

    private function assertEnvelopeRejected(string $body, string $secret, int $ts, string $expectedReason): void
    {
        $sig = PaymosWebhookVerifier::buildSignatureHeader($secret, $ts, $body);
        try {
            PaymosWebhookVerifier::verifyAndDecode($body, $sig, $secret, null, 300, $ts, true);
            self::fail("Expected WebhookVerificationException ({$expectedReason})");
        } catch (WebhookVerificationException $e) {
            self::assertSame(400, $e->getHttpStatus());
            self::assertSame($expectedReason, $e->getReasonCode());
        }
    }
}
