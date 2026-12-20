<?php

declare(strict_types=1);

// Minimal loopback mock Paymos Merchant API v1 server for real ext-curl integration tests.
// Reads state file path from PAYMOS_MOCK_STATE_FILE env var.

$stateFile = getenv('PAYMOS_MOCK_STATE_FILE') ?: '';
$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
$uri = $_SERVER['REQUEST_URI'] ?? '/';
$parsed = parse_url($uri);
$path = is_array($parsed) && isset($parsed['path']) ? $parsed['path'] : '/';
$query = is_array($parsed) && isset($parsed['query']) && $parsed['query'] !== '' ? ('?' . $parsed['query']) : '';
$rawBody = file_get_contents('php://input');
if (!is_string($rawBody)) {
    $rawBody = '';
}

$auth = $_SERVER['HTTP_AUTHORIZATION'] ?? '';
$ts = $_SERVER['HTTP_X_REQUEST_TIMESTAMP'] ?? '';

$secretsByKey = [
    'pk_test_flight_key' => 'sk_test_flight_secret',
    'rk_test_flight_key' => 'sk_test_flight_payout_secret',
];

$state = ['requests' => [], 'counters' => []];
if ($stateFile !== '' && is_file($stateFile)) {
    $loaded = json_decode((string) file_get_contents($stateFile), true);
    if (is_array($loaded)) {
        $state = $loaded;
    }
}

$state['requests'][] = [
    'method'        => $method,
    'path'          => $path,
    'query'         => $query,
    'authorization' => $auth,
    'timestamp'     => $ts,
    'body'          => $rawBody,
];

$respondJson = static function (int $status, array $payload, array $extraHeaders = []) use ($stateFile, &$state): void {
    if ($stateFile !== '') {
        file_put_contents($stateFile, json_encode($state, JSON_THROW_ON_ERROR));
    }
    http_response_code($status);
    header('Content-Type: application/json; charset=utf-8');
    foreach ($extraHeaders as $k => $v) {
        header($k . ': ' . $v);
    }
    echo json_encode($payload, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
    exit;
};

// Unsigned GET /v1/time
if ($method === 'GET' && $path === '/v1/time') {
    if ($auth !== '' || $ts !== '') {
        $respondJson(400, [
            'type'   => 'about:blank',
            'title'  => 'Bad Request',
            'status' => 400,
            'code'   => 'unexpected_auth',
            'detail' => 'GET /v1/time must be unsigned.',
        ]);
    }
    $respondJson(200, ['server_time' => 1700000000]);
}

// Verify HMAC-SHA256 signature on all signed routes
if (!str_starts_with($auth, 'HMAC-SHA256 ') || $ts === '') {
    $respondJson(401, [
        'type'   => 'about:blank',
        'title'  => 'Unauthorized',
        'status' => 401,
        'code'   => 'authentication',
        'detail' => 'Missing HMAC-SHA256 signature.',
    ]);
}
$credPart = substr($auth, strlen('HMAC-SHA256 '));
$colon = strpos($credPart, ':');
if ($colon === false) {
    $respondJson(401, ['type' => 'about:blank', 'title' => 'Unauthorized', 'status' => 401, 'detail' => 'Bad auth']);
}
$apiKey = substr($credPart, 0, $colon);
$sigB64 = substr($credPart, $colon + 1);
$secret = $secretsByKey[$apiKey] ?? null;
if ($secret === null) {
    $respondJson(401, ['type' => 'about:blank', 'title' => 'Unauthorized', 'status' => 401, 'detail' => 'Unknown key']);
}
$bodyHash = $rawBody === '' ? '' : hash('sha256', $rawBody);
$canonical = $ts . "\n" . strtoupper($method) . "\n" . $path . "\n" . $query . "\n" . $bodyHash;
$expectedSig = base64_encode(hash_hmac('sha256', $canonical, $secret, true));
if (!hash_equals($expectedSig, $sigB64)) {
    $respondJson(401, [
        'type'   => 'about:blank',
        'title'  => 'Unauthorized',
        'status' => 401,
        'code'   => 'invalid_signature',
        'detail' => 'Signature mismatch.',
    ]);
}

// Special test trigger paths
if ($method === 'GET' && $path === '/v1/invoices/inv_redirect') {
    if ($stateFile !== '') {
        file_put_contents($stateFile, json_encode($state, JSON_THROW_ON_ERROR));
    }
    http_response_code(302);
    header('Location: http://127.0.0.1:1/never-follow');
    exit;
}

if ($method === 'GET' && $path === '/v1/invoices/inv_oversize') {
    if ($stateFile !== '') {
        file_put_contents($stateFile, json_encode($state, JSON_THROW_ON_ERROR));
    }
    http_response_code(200);
    header('Content-Type: application/json');
    echo '{"pad":"' . str_repeat('A', 1200000) . '"}';
    exit;
}

if ($method === 'GET' && $path === '/v1/invoices/inv_503_then_ok') {
    $count = (int) ($state['counters']['inv_503'] ?? 0);
    $state['counters']['inv_503'] = $count + 1;
    if ($count === 0) {
        $respondJson(503, [
            'type'   => 'about:blank',
            'title'  => 'Service Unavailable',
            'status' => 503,
            'code'   => 'unavailable',
            'detail' => 'Transient upstream outage.',
        ]);
    }
    $respondJson(200, [
        'invoice_id'  => 'inv_503_then_ok',
        'project_id'  => 'prj_flight01',
        'status'      => 'awaiting_client',
        'is_final'    => false,
        'is_test'     => true,
        'payment_url' => 'https://checkout.paymos.io/invoice/inv_503_then_ok',
        'created_at'  => 1700000000,
        'updated_at'  => 1700000005,
    ]);
}

if ($method === 'GET' && $path === '/v1/invoices/inv_bad_url') {
    $respondJson(200, [
        'invoice_id'  => 'inv_bad_url',
        'project_id'  => 'prj_flight01',
        'status'      => 'awaiting_client',
        'is_final'    => false,
        'is_test'     => true,
        'payment_url' => 'https://checkout.paymos.io/invoice/inv_different_id',
        'created_at'  => 1700000000,
        'updated_at'  => 1700000000,
    ]);
}

if ($method === 'GET' && $path === '/v1/invoices/inv_wrong_env') {
    $respondJson(200, [
        'invoice_id'  => 'inv_wrong_env',
        'project_id'  => 'prj_flight01',
        'status'      => 'awaiting_client',
        'is_final'    => false,
        'is_test'     => false,
        'payment_url' => 'https://checkout.paymos.io/invoice/inv_wrong_env',
        'created_at'  => 1700000000,
        'updated_at'  => 1700000000,
    ]);
}

if ($method === 'GET' && $path === '/v1/invoices/inv_paid_late') {
    $respondJson(200, [
        'invoice_id'           => 'inv_paid_late',
        'project_id'           => 'prj_flight01',
        'status'               => 'expired',
        'is_final'             => true,
        'is_test'              => true,
        'payment_url'          => 'https://pay.paymos.io/i/inv_paid_late',
        'applied_fee_percent'  => 1.0,
        'customer_fee_percent' => 0,
        'payment'              => [
            'currency' => 'USDT',
            'network'  => 'TON',
            'chain_id' => -239,
            'expected' => '25.00',
            'paid'     => '25.00',
        ],
        'created_at'   => 1700000000,
        'expires_at'   => 1700001800,
        'paid_late_at' => 1700002400,
        'updated_at'   => 1700002400,
    ]);
}

if ($method === 'POST' && $path === '/v1/invoices') {
    $data = json_decode($rawBody, true);
    $ext = is_array($data) ? ($data['external_order_id'] ?? '') : '';

    if ($ext === 'trigger-429-retry') {
        $count = (int) ($state['counters']['post_429'] ?? 0);
        $state['counters']['post_429'] = $count + 1;
        if ($count === 0) {
            $respondJson(429, [
                'type'   => 'about:blank',
                'title'  => 'Too Many Requests',
                'status' => 429,
                'code'   => 'rate_limit',
                'detail' => 'Rate limit hit.',
            ], ['Retry-After' => '2']);
        }
    }

    if ($ext === 'trigger-500-no-retry') {
        $respondJson(500, [
            'type'   => 'about:blank',
            'title'  => 'Internal Server Error',
            'status' => 500,
            'code'   => 'server',
            'detail' => 'Failure leaking sk_test_flight_secret',
        ]);
    }

    $respondJson(201, [
        'invoice_id'  => 'inv_created_01',
        'project_id'  => $data['project_id'] ?? 'prj_flight01',
        'status'      => 'awaiting_client',
        'is_final'    => false,
        'is_test'     => true,
        'payment_url' => 'https://checkout.paymos.io/invoice/inv_created_01',
        'order'       => [
            'external_id' => $ext,
            'amount'      => $data['amount'] ?? '10.00',
            'currency'    => $data['currency'] ?? 'USD',
            'products'    => $data['products'] ?? [],
        ],
        'created_at'  => 1700000000,
        'updated_at'  => 1700000000,
    ]);
}

if ($method === 'GET' && $path === '/v1/invoices') {
    parse_str(ltrim($query, '?'), $qParams);
    if (($qParams['cursor'] ?? null) === 'missing_items') {
        $respondJson(200, ['next_cursor' => null]);
    }
    if (($qParams['cursor'] ?? null) === 'corrupt_item') {
        $respondJson(200, ['items' => ['not-an-object'], 'next_cursor' => null]);
    }
    $respondJson(200, [
        'items' => [
            [
                'invoice_id'  => 'inv_list_01',
                'project_id'  => 'prj_flight01',
                'status'      => 'paid',
                'is_final'    => true,
                'is_test'     => true,
                'payment_url' => 'https://checkout.paymos.io/invoice/inv_list_01',
                'created_at'  => 1700000100,
                'updated_at'  => 1700000200,
            ],
        ],
        'next_cursor' => null,
    ]);
}

if ($method === 'POST' && preg_match('#\A/v1/invoices/([A-Za-z0-9_-]+)/confirm-payment\z#', $path, $m) === 1) {
    $data = json_decode($rawBody, true);
    $respondJson(200, [
        'invoice_id'  => $m[1],
        'project_id'  => 'prj_flight01',
        'status'      => 'awaiting_payment',
        'is_final'    => false,
        'is_test'     => true,
        'payment_url' => 'https://checkout.paymos.io/invoice/' . $m[1],
        'payment'     => [
            'currency' => is_array($data) ? ($data['currency'] ?? 'USDT') : 'USDT',
            'network'  => is_array($data) ? ($data['network'] ?? 'TRC20') : 'TRC20',
            'expected' => '59.00',
        ],
        'created_at'  => 1700000000,
        'updated_at'  => 1700000050,
    ]);
}

if ($method === 'POST' && preg_match('#\A/v1/invoices/([A-Za-z0-9_-]+)/cancel\z#', $path, $m) === 1) {
    $data = json_decode($rawBody, true);
    $respondJson(200, [
        'invoice_id'  => $m[1],
        'project_id'  => 'prj_flight01',
        'status'      => 'cancelled',
        'is_final'    => true,
        'is_test'     => true,
        'payment_url' => 'https://checkout.paymos.io/invoice/' . $m[1],
        'reason'      => $data['reason'] ?? '',
        'created_at'  => 1700000000,
        'updated_at'  => 1700000100,
    ]);
}

if ($method === 'POST' && $path === '/v1/payment-channels') {
    $data = json_decode($rawBody, true);
    $respondJson(201, [
        'id'                    => 'pc_prov_01',
        'project_id'            => $data['project_id'] ?? 'prj_flight01',
        'external_id'           => $data['external_id'] ?? 'cust-1',
        'status'                => 'provisioning',
        'is_accepting_payments' => false,
        'is_fully_provisioned'  => false,
        'is_test'               => true,
        'applied_fee_percent'   => 1.5,
        'customer_fee_percent'  => 0,
        'networks'              => [
            [
                'network' => 'TON',
                'status'  => 'provisioning',
                'tokens'  => [
                    ['symbol' => 'USDT'],
                ],
            ],
            [
                'network' => 'TRC20',
                'status'  => 'active',
                'address' => 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t',
                'tokens'  => [
                    ['symbol' => 'USDT', 'minimum_deposit' => '1.00'],
                ],
            ],
        ],
        'created_at' => 1700000000,
        'updated_at' => 1700000000,
    ]);
}

if ($method === 'GET' && preg_match('#\A/v1/payment-channels/([A-Za-z0-9_-]+)\z#', $path, $m) === 1) {
    $respondJson(200, [
        'id'                  => $m[1] === 'pc_wrong_id' ? 'pc_other' : $m[1],
        'project_id'          => 'prj_flight01',
        'external_id'         => 'cust-1',
        'status'              => 'active',
        'is_test'             => true,
        'applied_fee_percent' => 1.0,
        'networks'            => [],
    ]);
}

if ($method === 'GET' && $path === '/v1/payment-channels') {
    $respondJson(200, [
        'items' => [
            [
                'id'                  => 'pc_prov_01',
                'project_id'          => 'prj_flight01',
                'external_id'         => 'cust-1',
                'status'              => 'active',
                'is_test'             => true,
                'applied_fee_percent' => 1.0,
                'networks'            => [],
            ],
        ],
        'next_cursor' => null,
    ]);
}

if ($method === 'POST' && preg_match('#\A/v1/payment-channels/([A-Za-z0-9_-]+)/(block|unblock)\z#', $path, $m) === 1) {
    $respondJson(200, [
        'id'                  => $m[1],
        'project_id'          => 'prj_flight01',
        'status'              => $m[2] === 'block' ? 'blocked' : 'active',
        'is_test'             => true,
        'applied_fee_percent' => 1.0,
        'networks'            => [],
    ]);
}

if ($method === 'GET' && preg_match('#\A/v1/payment-channel-deposits/([A-Za-z0-9_-]+)\z#', $path, $m) === 1) {
    $respondJson(200, [
        'id'                  => $m[1] === 'pcd_wrong_id' ? 'pcd_other' : $m[1],
        'payment_channel_id'  => 'pc_prov_01',
        'status'              => 'confirmed',
        'is_test'             => true,
        'network'             => 'TON',
        'chain_id'            => -239,
        'currency'            => 'USDT',
        'gross'               => '100.00',
        'fee'                 => '1.50',
        'net'                 => '98.50',
        'applied_fee_percent' => 1.5,
    ]);
}

if ($method === 'GET' && $path === '/v1/payment-channel-deposits') {
    parse_str(ltrim($query, '?'), $qParams);
    if (($qParams['cursor'] ?? null) === 'null_cursor') {
        $respondJson(200, [
            'items'       => [],
            'next_cursor' => null,
        ]);
    }
    if (($qParams['cursor'] ?? null) === 'bad_blocked') {
        $respondJson(200, [
            'items'       => [],
            'next_cursor' => 'wm_cursor_bad',
            'blocked'     => [
                'deposit_id' => 'inv_not_pcd',
                'reason'     => 'bad',
            ],
        ]);
    }
    $payload = [
        'items' => [
            [
                'id'                  => 'pcd_01',
                'payment_channel_id'  => 'pc_prov_01',
                'status'              => 'confirmed',
                'is_test'             => true,
                'network'             => 'TON',
                'chain_id'            => -239,
                'currency'            => 'USDT',
                'gross'               => '100.00',
                'fee'                 => '1.00',
                'net'                 => '99.00',
                'applied_fee_percent' => 1.0,
            ],
        ],
        'next_cursor' => 'wm_cursor_01',
    ];
    if (($qParams['confirmed_from'] ?? null) === '0') {
        $payload['blocked'] = [
            'deposit_id' => 'pcd_blocked_01',
            'reason'     => 'awaiting_confirmations',
        ];
    }
    $respondJson(200, $payload);
}

if ($method === 'POST' && $path === '/v1/refunds') {
    $data = json_decode($rawBody, true);
    $reqInvoiceId = is_array($data) ? ($data['invoice_id'] ?? 'inv_1') : 'inv_1';
    $respondJson(201, [
        'withdrawal_id'     => 'wdr_ref_01',
        'invoice_id'        => $reqInvoiceId === 'inv_ref_wrong' ? 'inv_other' : $reqInvoiceId,
        'project_id'        => 'prj_flight01',
        'mode'              => is_array($data) ? ($data['mode'] ?? 'full') : 'full',
        'external_order_id' => is_array($data) ? ($data['external_order_id'] ?? 'ref-1') : 'ref-1',
        'amount'            => '0.000000000000000001',
        'currency'          => 'USDT',
        'network'           => 'ERC20',
        'status'            => 'created',
        'type'              => 'refund',
        'is_test'           => true,
        'first_sender'      => '0x1111111111111111111111111111111111111111',
        'created_at'        => 1700000000,
    ]);
}

if ($method === 'GET' && preg_match('#\A/v1/refunds/([A-Za-z0-9_-]+)\z#', $path, $m) === 1) {
    $respondJson(200, [
        'withdrawal_id' => $m[1] === 'wdr_ref_wrong' ? 'wdr_ref_other' : $m[1],
        'invoice_id'    => 'inv_created_01',
        'mode'          => 'overpayment',
        'amount'        => '1.250000000000000000',
        'currency'      => 'USDT',
        'network'       => 'TRC20',
        'status'        => 'completed',
        'type'          => 'refund',
        'is_test'       => true,
    ]);
}

if ($method === 'GET' && $path === '/v1/refunds') {
    $respondJson(200, [
        'items' => [
            [
                'withdrawal_id' => 'wdr_ref_01',
                'invoice_id'    => 'inv_created_01',
                'mode'          => 'full',
                'amount'        => '10.00',
                'currency'      => 'USDT',
                'network'       => 'TRC20',
                'status'        => 'created',
                'type'          => 'refund',
                'is_test'       => true,
            ],
        ],
        'next_cursor' => null,
    ]);
}

if ($method === 'GET' && $path === '/v1/balances') {
    $respondJson(200, [
        ['currency' => 'USDT', 'available' => '250.50'],
        ['currency' => 'USDC', 'available' => '100.00'],
    ]);
}

if ($method === 'POST' && $path === '/v1/withdrawals') {
    $data = json_decode($rawBody, true);
    $respondJson(201, [
        'withdrawal_id'       => 'wdr_out_01',
        'external_order_id'   => $data['external_order_id'] ?? 'payout-1',
        'status'              => 'created',
        'is_final'            => false,
        'is_test'             => true,
        'amount'              => $data['amount'] ?? '25.00',
        'currency'            => $data['currency'] ?? 'USDT',
        'network'             => $data['network'] ?? 'TRC20',
        'destination_address' => $data['destination_address'] ?? 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t',
        'created_at'          => 1700000000,
    ]);
}

if ($method === 'GET' && preg_match('#\A/v1/withdrawals/([A-Za-z0-9_-]+)\z#', $path, $m) === 1) {
    $respondJson(200, [
        'withdrawal_id' => $m[1] === 'wdr_wrong_id' ? 'wdr_other' : $m[1],
        'status'        => 'completed',
        'is_final'      => true,
        'is_test'       => true,
        'amount'        => '25.00',
        'currency'      => 'USDT',
        'network'       => 'TRC20',
    ]);
}

if ($method === 'GET' && $path === '/v1/withdrawals') {
    $respondJson(200, [
        'items' => [
            [
                'withdrawal_id' => 'wdr_out_01',
                'status'        => 'completed',
                'is_final'      => true,
                'is_test'       => true,
                'amount'        => '25.00',
                'currency'      => 'USDT',
                'network'       => 'TRC20',
            ],
        ],
        'next_cursor' => null,
    ]);
}

if ($method === 'POST' && preg_match('#\A/v1/withdrawals/([A-Za-z0-9_-]+)/cancel\z#', $path, $m) === 1) {
    $data = json_decode($rawBody, true);
    if (!is_array($data) || !isset($data['reason']) || !is_string($data['reason']) || trim($data['reason']) === '') {
        $respondJson(400, [
            'type'   => 'about:blank',
            'title'  => 'Bad Request',
            'status' => 400,
            'code'   => 'validation',
            'detail' => 'Cancel withdrawal requires a non-empty reason.',
        ]);
    }
    $respondJson(200, [
        'withdrawal_id' => $m[1] === 'wdr_wrong_cancel_id' ? 'wdr_other' : $m[1],
        'status'        => 'cancelled',
        'reason'        => $data['reason'],
        'is_final'      => true,
        'is_test'       => true,
        'amount'        => '25.00',
        'currency'      => 'USDT',
        'network'       => 'TRC20',
    ]);
}

$respondJson(404, [
    'type'   => 'about:blank',
    'title'  => 'Not Found',
    'status' => 404,
    'code'   => 'not_found',
    'detail' => 'Mock route not found.',
]);
