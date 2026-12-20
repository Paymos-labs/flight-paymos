<?php

declare(strict_types=1);

namespace Paymos\Flight\Tests;

use InvalidArgumentException;
use Paymos\Flight\Http\HttpResponse;
use Paymos\Flight\Http\PaymosTransportInterface;
use Paymos\Flight\PaymosApiException;
use Paymos\Flight\PaymosClient;
use Paymos\Flight\PaymosConfig;
use Paymos\Flight\PaymosRedirectException;
use PHPUnit\Framework\TestCase;

/**
 * End-to-end live loopback HTTP integration tests exercising PaymosClient over real CurlPaymosTransport.
 */
final class PaymosClientLiveMockTest extends TestCase
{
    /** @var resource|null */
    private static $serverProcess = null;
    private static string $baseUrl = '';
    private static string $stateFile = '';

    public static function setUpBeforeClass(): void
    {
        $sock = stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr);
        if ($sock === false) {
            self::fail("Unable to allocate loopback port: {$errstr}");
        }
        $name = stream_socket_get_name($sock, false);
        fclose($sock);
        if (!is_string($name) || !str_contains($name, ':')) {
            self::fail('Unable to parse allocated loopback port.');
        }
        [, $port] = explode(':', $name, 2);

        self::$baseUrl = "http://127.0.0.1:{$port}";
        self::$stateFile = sys_get_temp_dir() . '/paymos_flight_mock_' . getmypid() . '_' . bin2hex(random_bytes(4)) . '.json';
        file_put_contents(self::$stateFile, json_encode(['requests' => [], 'counters' => []], JSON_THROW_ON_ERROR));

        $router = __DIR__ . '/fixtures/mock_paymos_server.php';
        $cmd = [PHP_BINARY, '-S', "127.0.0.1:{$port}", $router];
        $env = array_merge($_ENV, $_SERVER, ['PAYMOS_MOCK_STATE_FILE' => self::$stateFile]);
        // Strip non-string env entries for proc_open
        $cleanEnv = [];
        foreach ($env as $k => $v) {
            if (is_string($k) && is_string($v)) {
                $cleanEnv[$k] = $v;
            }
        }

        $descriptors = [
            0 => ['pipe', 'r'],
            1 => ['pipe', 'w'],
            2 => ['pipe', 'w'],
        ];
        $proc = proc_open($cmd, $descriptors, $pipes, null, $cleanEnv);
        if (!is_resource($proc)) {
            self::fail('Unable to launch loopback mock PHP server.');
        }
        self::$serverProcess = $proc;

        // Wait until port accepts connections (up to 3 seconds)
        $ready = false;
        for ($i = 0; $i < 60; $i++) {
            $fp = @fsockopen('127.0.0.1', (int) $port, $e, $s, 0.05);
            if (is_resource($fp)) {
                fclose($fp);
                $ready = true;
                break;
            }
            usleep(50000);
        }
        if (!$ready) {
            self::tearDownAfterClass();
            self::fail('Loopback mock PHP server did not become ready in time.');
        }
    }

    public static function tearDownAfterClass(): void
    {
        if (is_resource(self::$serverProcess)) {
            proc_terminate(self::$serverProcess);
            proc_close(self::$serverProcess);
            self::$serverProcess = null;
        }
        if (self::$stateFile !== '' && is_file(self::$stateFile)) {
            @unlink(self::$stateFile);
        }
    }

    protected function setUp(): void
    {
        file_put_contents(self::$stateFile, json_encode(['requests' => [], 'counters' => []], JSON_THROW_ON_ERROR));
    }

    private function paymentClient(?callable $clock = null, ?callable $sleeper = null): PaymosClient
    {
        $config = new PaymosConfig(
            apiKey: 'pk_test_flight_key',
            apiSecret: 'sk_test_flight_secret',
            projectId: 'prj_flight01',
            baseUrl: self::$baseUrl,
            allowLoopbackHttp: true,
            timeoutSeconds: 5,
            maxRetries: 2,
            baseRetryDelayMs: 10
        );

        return new PaymosClient($config, null, $clock, $sleeper ?? static function (int $ms): void {
        });
    }

    private function payoutClient(?callable $clock = null): PaymosClient
    {
        $config = new PaymosConfig(
            apiKey: 'rk_test_flight_key',
            apiSecret: 'sk_test_flight_payout_secret',
            baseUrl: self::$baseUrl,
            allowLoopbackHttp: true,
            timeoutSeconds: 5,
            maxRetries: 2,
            baseRetryDelayMs: 10
        );

        return new PaymosClient($config, null, $clock, static function (int $ms): void {
        });
    }

    /**
     * @return array{requests:list<array<string, mixed>>, counters:array<string, int>}
     */
    private function readMockState(): array
    {
        $decoded = json_decode((string) file_get_contents(self::$stateFile), true, 32, JSON_THROW_ON_ERROR);
        self::assertIsArray($decoded);

        return $decoded;
    }

    public function testGetServerTimeIsStrictlyUnsigned(): void
    {
        $res = $this->paymentClient()->getServerTime();
        self::assertSame(1700000000, $res['server_time']);

        $state = $this->readMockState();
        self::assertCount(1, $state['requests']);
        self::assertSame('', $state['requests'][0]['authorization']);
        self::assertSame('', $state['requests'][0]['timestamp']);

        // [M-01] Missing or non-positive server_time fails closed
        $badTransport = new class () implements PaymosTransportInterface {
            public function send(
                string $method,
                string $url,
                array $headers,
                ?string $body,
                int $timeoutSeconds,
                bool $allowLoopbackHttp,
                int $maxResponseBytes
            ): HttpResponse {
                return new HttpResponse(200, ['content-type' => 'application/json'], '{"unix":1700000000}');
            }
        };
        $badClient = new PaymosClient(
            new PaymosConfig(apiKey: 'pk_test_flight_key', apiSecret: 'sk_test_flight_secret'),
            $badTransport
        );
        try {
            $badClient->getServerTime();
            self::fail('Expected invalid_upstream_payload when server_time is absent');
        } catch (PaymosApiException $e) {
            self::assertSame('invalid_upstream_payload', $e->getErrorCode());
        }
    }

    public function testInvoiceLifecycleProductsMultilineWgtRuleAndPaidLate(): void
    {
        $client = $this->paymentClient();

        // Valid invoice with multiline description, free "0.00" product, uppercase WGT_123 (case-sensitive ordinal wgt_ ban)
        $created = $client->createInvoice([
            'amount'               => '59.00',
            'currency'             => 'USD',
            'external_order_id'    => 'WGT_allowed_uppercase',
            'customer_fee_percent' => 50,
            'client_id'            => 'cust_123',
            'products'             => [
                [
                    'title'       => 'Pro Plan',
                    'description' => "Line 1\nLine 2\r\nLine 3",
                    'quantity'    => 1,
                    'unit_amount' => '59.00',
                ],
                [
                    'title'       => 'Bonus Onboarding',
                    'quantity'    => 1,
                    'unit_amount' => '0.00',
                ],
            ],
        ]);
        self::assertSame('inv_created_01', $created['invoice_id']);
        self::assertSame('https://checkout.paymos.io/invoice/inv_created_01', $created['payment_url']);

        // Lowercase wgt_ prefix MUST be rejected on createInvoice
        try {
            $client->createInvoice([
                'amount'            => '10.00',
                'currency'          => 'USD',
                'external_order_id' => 'wgt_forbidden',
            ]);
            self::fail('Expected lowercase wgt_ external_order_id to be rejected');
        } catch (InvalidArgumentException) {
            $this->addToAssertionCount(1);
        }

        // Fiat + network MUST be rejected
        try {
            $client->createInvoice([
                'amount'            => '10.00',
                'currency'          => 'USD',
                'network'           => 'TRC20',
                'external_order_id' => 'ord-fiat-net',
            ]);
            self::fail('Expected fiat+network combination to be rejected');
        } catch (InvalidArgumentException) {
            $this->addToAssertionCount(1);
        }

        // [H-06] Float customer_fee_percent MUST be rejected (strict integer 0..100)
        try {
            $client->createInvoice([
                'amount'               => '10.00',
                'currency'             => 'USD',
                'external_order_id'    => 'ord-float-fee',
                'customer_fee_percent' => 12.5,
            ]);
            self::fail('Expected float customer_fee_percent to be rejected');
        } catch (InvalidArgumentException) {
            $this->addToAssertionCount(1);
        }

        // [L-02] confirmInvoicePayment binds invoice_id + validates currency/network
        $confirmed = $client->confirmInvoicePayment('inv_created_01', 'USDT', 'TRC20');
        self::assertSame('inv_created_01', $confirmed['invoice_id']);
        self::assertSame('awaiting_payment', $confirmed['status']);
        self::assertSame('USDT', $confirmed['payment']['currency']);
        self::assertSame('TRC20', $confirmed['payment']['network']);
        try {
            $client->confirmInvoicePayment('not_inv_id', 'USDT', 'TRC20');
            self::fail('Expected unprefixed invoice_id to fail on confirmInvoicePayment');
        } catch (InvalidArgumentException) {
            $this->addToAssertionCount(1);
        }

        // getInvoice with paid_late + negative TON chain_id (-239)
        $late = $client->getInvoice('inv_paid_late');
        self::assertSame('expired', $late['status']);
        self::assertSame(-239, $late['payment']['chain_id']);
        self::assertSame(1700002400, $late['paid_late_at']);

        // [M-04] listInvoices allows Unix epoch 0 for created_from < created_to <= 253402300799
        $list = $client->listInvoices([
            'project_id'   => 'prj_flight01',
            'status'       => ['paid_over', 'paid'],
            'created_from' => 0,
            'created_to'   => 253402300799,
            'limit'        => 50,
        ]);
        self::assertCount(1, $list['items']);

        // [H-06] client_id filter removed from listInvoices
        try {
            $client->listInvoices(['client_id' => 'cust_123']);
            self::fail('Expected client_id filter to be rejected on listInvoices');
        } catch (InvalidArgumentException) {
            $this->addToAssertionCount(1);
        }

        // [H-07] Missing or corrupt list items fail closed
        foreach (['missing_items', 'corrupt_item'] as $badCursor) {
            try {
                $client->listInvoices(['cursor' => $badCursor]);
                self::fail("Expected invalid_upstream_payload for cursor={$badCursor}");
            } catch (PaymosApiException $e) {
                self::assertSame('invalid_upstream_payload', $e->getErrorCode());
            }
        }

        // Duplicate status filter rejected
        try {
            $client->listInvoices(['status' => ['paid', 'paid']]);
            self::fail('Expected duplicate status filter to be rejected');
        } catch (InvalidArgumentException) {
            $this->addToAssertionCount(1);
        }

        // created_from >= created_to or > 253_402_300_799 rejected
        try {
            $client->listInvoices(['created_from' => 1700000000, 'created_to' => 1700000000]);
            self::fail('Expected created_from >= created_to to fail');
        } catch (InvalidArgumentException) {
            $this->addToAssertionCount(1);
        }
        try {
            $client->listInvoices(['created_to' => 253402300800]);
            self::fail('Expected created_to > 253402300799 to fail');
        } catch (InvalidArgumentException) {
            $this->addToAssertionCount(1);
        }

        // cancelInvoice UTF-16 code unit boundary: 250 emoji (500 UTF-16 code units) passes, 251 (502) fails
        $okEmojiReason = str_repeat("\u{1F600}", 250);
        $cancelled = $client->cancelInvoice('inv_created_01', $okEmojiReason);
        self::assertSame('cancelled', $cancelled['status']);

        try {
            $client->cancelInvoice('inv_created_01', str_repeat("\u{1F600}", 251));
            self::fail('Expected 502 UTF-16 code unit cancel reason to be rejected');
        } catch (InvalidArgumentException) {
            $this->addToAssertionCount(1);
        }

        // Response validation: mismatched Hosted Checkout URL invoice_id & wrong is_test environment fail closed
        try {
            $client->getInvoice('inv_bad_url');
            self::fail('Expected mismatched payment_url invoice_id to fail closed');
        } catch (PaymosApiException $e) {
            self::assertSame('invalid_upstream_payload', $e->getErrorCode());
        }

        try {
            $client->getInvoice('inv_wrong_env');
            self::fail('Expected mismatched is_test environment to fail closed');
        } catch (PaymosApiException $e) {
            self::assertSame('invalid_upstream_payload', $e->getErrorCode());
        }
    }

    public function testPaymentChannelsProvisioningDepositsAndRefunds(): void
    {
        $client = $this->paymentClient();

        // Provisioning payment channel omits address & minimum_deposit + numeric applied_fee_percent
        $ch = $client->createPaymentChannel('prj_flight01', 'customer-42');
        self::assertSame('pc_prov_01', $ch['id']);
        self::assertSame('provisioning', $ch['status']);
        self::assertSame(1.5, $ch['applied_fee_percent']);
        self::assertSame(0, $ch['customer_fee_percent']);
        self::assertArrayNotHasKey('address', $ch['networks'][0]);
        self::assertArrayNotHasKey('minimum_deposit', $ch['networks'][0]['tokens'][0]);

        // Verify strict 2-field wire payload
        $state = $this->readMockState();
        $sentBody = json_decode((string) $state['requests'][0]['body'], true, 16, JSON_THROW_ON_ERROR);
        self::assertSame(['project_id' => 'prj_flight01', 'external_id' => 'customer-42'], $sentBody);

        self::assertSame('pc_prov_01', $client->getPaymentChannel('pc_prov_01')['id']);
        self::assertCount(1, $client->listPaymentChannels(['project_id' => 'prj_flight01'])['items']);
        self::assertSame('blocked', $client->blockPaymentChannel('pc_prov_01')['status']);
        self::assertSame('active', $client->unblockPaymentChannel('pc_prov_01')['status']);

        // [H-07] Response ID binding on getPaymentChannel
        try {
            $client->getPaymentChannel('pc_wrong_id');
            self::fail('Expected ID mismatch failure on getPaymentChannel');
        } catch (PaymosApiException $e) {
            self::assertSame('invalid_upstream_payload', $e->getErrorCode());
        }

        // [C-03] Canonical listPaymentChannelDeposits filters + required next_cursor + blocked + pcd_ + is_test
        $deposits = $client->listPaymentChannelDeposits([
            'project_id'         => 'prj_flight01',
            'payment_channel_id' => 'pc_prov_01',
            'confirmed_from'     => 0,
            'limit'              => 25,
        ]);
        self::assertSame('pcd_01', $deposits['items'][0]['id']);
        self::assertTrue($deposits['items'][0]['is_test']);
        self::assertSame(-239, $deposits['items'][0]['chain_id']);
        self::assertSame('wm_cursor_01', $deposits['next_cursor']);
        self::assertSame('pcd_blocked_01', $deposits['blocked']['deposit_id']);
        self::assertSame('awaiting_confirmations', $deposits['blocked']['reason']);

        // [C-03] Removed deposit filters MUST be rejected
        foreach (['status' => 'confirmed', 'updated_after' => 1700000000, 'created_from' => 0, 'created_to' => 1700000000] as $badKey => $badVal) {
            try {
                $client->listPaymentChannelDeposits([$badKey => $badVal]);
                self::fail("Expected {$badKey} filter to be rejected on listPaymentChannelDeposits");
            } catch (InvalidArgumentException) {
                $this->addToAssertionCount(1);
            }
        }

        // [C-03] Null next_cursor and malformed blocked fail closed
        foreach (['null_cursor', 'bad_blocked'] as $badCursor) {
            try {
                $client->listPaymentChannelDeposits(['cursor' => $badCursor]);
                self::fail("Expected invalid_upstream_payload for deposit cursor={$badCursor}");
            } catch (PaymosApiException $e) {
                self::assertSame('invalid_upstream_payload', $e->getErrorCode());
            }
        }

        // [C-03] getPaymentChannelDeposit(pcd_*) + ID binding
        $dep = $client->getPaymentChannelDeposit('pcd_01');
        self::assertSame('pcd_01', $dep['id']);
        self::assertTrue($dep['is_test']);
        try {
            $client->getPaymentChannelDeposit('pc_not_pcd');
            self::fail('Expected non-pcd_ ID to fail on getPaymentChannelDeposit');
        } catch (InvalidArgumentException) {
            $this->addToAssertionCount(1);
        }
        try {
            $client->getPaymentChannelDeposit('pcd_wrong_id');
            self::fail('Expected mismatched ID to fail on getPaymentChannelDeposit');
        } catch (PaymosApiException $e) {
            self::assertSame('invalid_upstream_payload', $e->getErrorCode());
        }

        // Refund: 1..200 external_order_id with NO wgt_ ban + 18dp amount + required bool is_test
        $longRefundId = 'wgt_refund_' . str_repeat('a', 189);
        self::assertSame(200, strlen($longRefundId));
        $refund = $client->createRefund('inv_created_01', 'full', $longRefundId);
        self::assertSame('wdr_ref_01', $refund['withdrawal_id']);
        self::assertSame('0.000000000000000001', $refund['amount']);
        self::assertTrue($refund['is_test']);

        // [H-07] createRefund invoice_id binding & getRefund withdrawal_id binding
        try {
            $client->createRefund('inv_ref_wrong', 'full', 'ref-mismatch');
            self::fail('Expected mismatched invoice_id on createRefund to fail closed');
        } catch (PaymosApiException $e) {
            self::assertSame('invalid_upstream_payload', $e->getErrorCode());
        }
        try {
            $client->getRefund('wdr_ref_wrong');
            self::fail('Expected mismatched withdrawal_id on getRefund to fail closed');
        } catch (PaymosApiException $e) {
            self::assertSame('invalid_upstream_payload', $e->getErrorCode());
        }

        self::assertSame('wdr_ref_01', $client->getRefund('wdr_ref_01')['withdrawal_id']);
        self::assertCount(1, $client->listRefunds([
            'invoice_id'   => 'inv_created_01',
            'created_from' => '2026-01-01T00:00:00Z',
            'created_to'   => '2026-01-02T00:00:00Z',
        ])['items']);
    }

    public function testPayoutKeyBalancesWithdrawalsAndRoleEnforcement(): void
    {
        $payout = $this->payoutClient();
        $payment = $this->paymentClient();

        // Payment key rejected on balances & withdrawals
        try {
            $payment->getBalances();
            self::fail('Expected payment key to be rejected on getBalances');
        } catch (InvalidArgumentException) {
            $this->addToAssertionCount(1);
        }

        // Payout key rejected on invoices
        try {
            $payout->getInvoice('inv_created_01');
            self::fail('Expected payout key to be rejected on getInvoice');
        } catch (InvalidArgumentException) {
            $this->addToAssertionCount(1);
        }

        // [C-01] GET /v1/balances returns top-level JSON array
        $balances = $payout->getBalances();
        self::assertTrue(array_is_list($balances));
        self::assertCount(2, $balances);
        self::assertSame('USDT', $balances[0]['currency']);
        self::assertSame('250.50', $balances[0]['available']);

        // [C-01] Wrapped object or numeric available fails closed on getBalances
        foreach (['{"balances":[{"currency":"USDT","available":"1.00"}]}', '[{"currency":"USDT","available":1.5}]'] as $badBalJson) {
            $badBalTransport = new class ($badBalJson) implements PaymosTransportInterface {
                public function __construct(private string $json) {}
                public function send(
                    string $method,
                    string $url,
                    array $headers,
                    ?string $body,
                    int $timeoutSeconds,
                    bool $allowLoopbackHttp,
                    int $maxResponseBytes
                ): HttpResponse {
                    return new HttpResponse(200, ['content-type' => 'application/json'], $this->json);
                }
            };
            $badBalClient = new PaymosClient(
                new PaymosConfig(apiKey: 'rk_test_flight_key', apiSecret: 'sk_test_flight_payout_secret'),
                $badBalTransport
            );
            try {
                $badBalClient->getBalances();
                self::fail('Expected invalid_upstream_payload on malformed balances payload');
            } catch (PaymosApiException $e) {
                self::assertSame('invalid_upstream_payload', $e->getErrorCode());
            }
        }

        // [H-06] project_id rejected on createWithdrawal
        try {
            $payout->createWithdrawal([
                'project_id'          => 'prj_flight01',
                'amount'              => '25.00',
                'currency'            => 'USDT',
                'network'             => 'TRC20',
                'destination_address' => 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t',
                'external_order_id'   => 'payout-has-prj',
            ]);
            self::fail('Expected project_id to be rejected on createWithdrawal');
        } catch (InvalidArgumentException) {
            $this->addToAssertionCount(1);
        }

        $wdr = $payout->createWithdrawal([
            'amount'              => '25.00',
            'currency'            => 'USDT',
            'network'             => 'TRC20',
            'destination_address' => 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t',
            'external_order_id'   => 'wgt_payout_allowed',
        ]);
        self::assertSame('wdr_out_01', $wdr['withdrawal_id']);
        self::assertSame('completed', $payout->getWithdrawal('wdr_out_01')['status']);

        // [H-07] Response ID mismatch fails closed on getWithdrawal
        try {
            $payout->getWithdrawal('wdr_wrong_id');
            self::fail('Expected ID mismatch on getWithdrawal to fail closed');
        } catch (PaymosApiException $e) {
            self::assertSame('invalid_upstream_payload', $e->getErrorCode());
        }

        // [H-06] & [M-04] listWithdrawals supports external_order_id + created_from=0 and rejects currency/network
        self::assertCount(1, $payout->listWithdrawals([
            'external_order_id' => 'payout-order-42',
            'created_from'      => 0,
            'created_to'        => 1700000000,
        ])['items']);
        foreach (['currency' => 'USDT', 'network' => 'TRC20'] as $removedKey => $removedVal) {
            try {
                $payout->listWithdrawals([$removedKey => $removedVal]);
                self::fail("Expected {$removedKey} to be rejected on listWithdrawals");
            } catch (InvalidArgumentException) {
                $this->addToAssertionCount(1);
            }
        }

        // [C-02] cancelWithdrawal requires reason (1..500 UTF-16) + wdr_ prefix + ID binding
        $cancelledWdr = $payout->cancelWithdrawal('wdr_out_01', str_repeat("\u{1F600}", 250));
        self::assertSame('cancelled', $cancelledWdr['status']);
        self::assertSame('wdr_out_01', $cancelledWdr['withdrawal_id']);
        try {
            $payout->cancelWithdrawal('wdr_out_01', '   ');
            self::fail('Expected blank reason to be rejected on cancelWithdrawal');
        } catch (InvalidArgumentException) {
            $this->addToAssertionCount(1);
        }
        try {
            $payout->cancelWithdrawal('wdr_out_01', str_repeat("\u{1F600}", 251));
            self::fail('Expected >500 UTF-16 code units reason to be rejected on cancelWithdrawal');
        } catch (InvalidArgumentException) {
            $this->addToAssertionCount(1);
        }
        try {
            $payout->cancelWithdrawal('inv_not_wdr', 'Merchant cancel');
            self::fail('Expected non-wdr_ ID to be rejected on cancelWithdrawal');
        } catch (InvalidArgumentException) {
            $this->addToAssertionCount(1);
        }
        try {
            $payout->cancelWithdrawal('wdr_wrong_cancel_id', 'Merchant cancel');
            self::fail('Expected mismatched withdrawal_id on cancelWithdrawal to fail closed');
        } catch (PaymosApiException $e) {
            self::assertSame('invalid_upstream_payload', $e->getErrorCode());
        }

        // Deposit-only NEAR & SUI rejected on createWithdrawal
        foreach (['NEAR', 'SUI'] as $depositOnlyNet) {
            try {
                $payout->createWithdrawal([
                    'amount'              => '10.00',
                    'currency'            => 'USDC',
                    'network'             => $depositOnlyNet,
                    'destination_address' => '0x1111111111111111111111111111111111111111',
                    'external_order_id'   => 'payout-bad-net',
                ]);
                self::fail("Expected deposit-only network {$depositOnlyNet} to be rejected for withdrawal");
            } catch (InvalidArgumentException) {
                $this->addToAssertionCount(1);
            }
        }
    }

    public function testRetryOn429And5xxGetRedirectRejectionOversizeAbortAndSecretRedaction(): void
    {
        $tick = 1700000000;
        $clock = static function () use (&$tick): int {
            $tick += 10;

            return $tick;
        };
        $sleeps = [];
        $sleeper = static function (int $ms) use (&$sleeps): void {
            $sleeps[] = $ms;
        };

        $client = $this->paymentClient($clock, $sleeper);

        // 1) POST 429 Retry-After: 2 -> retries with FRESH X-Request-Timestamp & fresh HMAC!
        $created = $client->createInvoice([
            'amount'            => '12.00',
            'currency'          => 'USD',
            'external_order_id' => 'trigger-429-retry',
        ]);
        self::assertSame('inv_created_01', $created['invoice_id']);
        self::assertSame([2000], $sleeps);

        $state = $this->readMockState();
        self::assertCount(2, $state['requests']);
        self::assertNotSame(
            $state['requests'][0]['timestamp'],
            $state['requests'][1]['timestamp'],
            'Retry must sign with a fresh X-Request-Timestamp'
        );
        self::assertNotSame(
            $state['requests'][0]['authorization'],
            $state['requests'][1]['authorization'],
            'Retry must compute a fresh HMAC-SHA256 signature'
        );

        // 2) GET 503 retries once and succeeds
        $sleeps = [];
        $inv = $client->getInvoice('inv_503_then_ok');
        self::assertSame('inv_503_then_ok', $inv['invoice_id']);
        self::assertSame([10], $sleeps);

        // 3) POST 500 NEVER retries & scrubs leaked API secret from upstream problem detail
        $sleeps = [];
        try {
            $client->createInvoice([
                'amount'            => '12.00',
                'currency'          => 'USD',
                'external_order_id' => 'trigger-500-no-retry',
            ]);
            self::fail('Expected PaymosApiException on 500');
        } catch (PaymosApiException $e) {
            self::assertSame(500, $e->getHttpStatus());
            self::assertSame([], $sleeps, 'POST 500 must not be retried');
            self::assertStringNotContainsString('sk_test_flight_secret', $e->getMessage());
            self::assertStringNotContainsString('sk_test_flight_secret', $e->getProblemDetails()->toJson());
        }

        // 4) 3xx redirect fails closed with PaymosRedirectException
        try {
            $client->getInvoice('inv_redirect');
            self::fail('Expected PaymosRedirectException on 302');
        } catch (PaymosRedirectException $e) {
            self::assertSame(302, $e->getRedirectStatus());
            self::assertSame('redirect_not_allowed', $e->getErrorCode());
        }

        // 5) Oversize > 1 MiB response aborted by CURLOPT_WRITEFUNCTION before buffering
        try {
            $client->getInvoice('inv_oversize');
            self::fail('Expected response_too_large on >1 MiB body');
        } catch (PaymosApiException $e) {
            self::assertSame('response_too_large', $e->getErrorCode());
        }
    }
}
