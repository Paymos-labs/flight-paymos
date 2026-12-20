<?php

declare(strict_types=1);

namespace Paymos\Flight\Tests;

use flight\Engine;
use flight\net\Request;
use InvalidArgumentException;
use Paymos\Flight\Http\BoundedRequest;
use Paymos\Flight\PaymosClient;
use Paymos\Flight\PaymosConfig;
use Paymos\Flight\PaymosFlightPlugin;
use Paymos\Flight\PaymosWebhookMiddleware;
use Paymos\Flight\PaymosWebhookVerifier;
use Paymos\Flight\Replay\FileReplayStore;
use Paymos\Flight\Replay\InMemoryReplayStore;
use Paymos\Flight\Replay\PaymosReplayStoreInterface;
use Paymos\Flight\WebhookVerificationException;
use PHPUnit\Framework\TestCase;
use RuntimeException;

/**
 * End-to-end integration tests running against REAL flight\Engine v3 routing & middleware!
 */
final class FlightIntegrationTest extends TestCase
{
    /** @var array<string, mixed> */
    private array $savedServer = [];

    /** @var array<string, mixed> */
    private array $savedGet = [];

    /** @var array<string, mixed> */
    private array $savedPost = [];

    /** @var array<string, mixed> */
    private array $savedRequest = [];

    private string $tempDir = '';

    /** @var list<string> */
    private array $tempFiles = [];

    protected function setUp(): void
    {
        $this->savedServer = $_SERVER;
        $this->savedGet = $_GET;
        $this->savedPost = $_POST;
        $this->savedRequest = $_REQUEST;
        $this->tempDir = sys_get_temp_dir() . '/paymos_flight_replay_' . getmypid() . '_' . bin2hex(random_bytes(4));
        $this->tempFiles = [];
    }

    protected function tearDown(): void
    {
        $_SERVER = $this->savedServer;
        $_GET = $this->savedGet;
        $_POST = $this->savedPost;
        $_REQUEST = $this->savedRequest;
        Request::$allowMethodOverride = true;

        foreach ($this->tempFiles as $tmpFile) {
            if (is_link($tmpFile) || is_file($tmpFile)) {
                @unlink($tmpFile);
            } elseif (is_dir($tmpFile)) {
                @rmdir($tmpFile);
            }
        }
        $this->tempFiles = [];

        if ($this->tempDir !== '' && is_dir($this->tempDir)) {
            foreach (glob($this->tempDir . '/*') ?: [] as $file) {
                @unlink($file);
            }
            @rmdir($this->tempDir);
        }
    }

    /**
     * Dispatch a simulated HTTP request through a real Flight v3 Engine instance and capture status, headers, and body.
     *
     * @param array<string, string|list<string>> $headers
     * @param array<string, mixed>               $query
     * @param array<string, mixed>               $post
     * @return array{status:int, headers:array<string, mixed>, body:string, echoed:string}
     */
    private function dispatchFlight(
        Engine $app,
        string $method,
        string $uri,
        array $headers,
        string $rawBody,
        array $query = [],
        array $post = [],
        string $scriptName = '/index.php'
    ): array {
        $_SERVER = [
            'REQUEST_METHOD' => $method,
            'REQUEST_URI'    => $uri,
            'SCRIPT_NAME'    => $scriptName,
            'SERVER_NAME'    => 'localhost',
            'HTTP_HOST'      => 'localhost',
            'SERVER_PROTOCOL'=> 'HTTP/1.1',
            'QUERY_STRING'   => parse_url($uri, PHP_URL_QUERY) ?? '',
        ];
        $_GET = $query;
        $_POST = $post;
        $_REQUEST = array_merge($query, $post);

        foreach ($headers as $name => $value) {
            $upper = strtoupper(str_replace('-', '_', $name));
            if ($upper === 'CONTENT_TYPE' || $upper === 'CONTENT_LENGTH' || $upper === 'CONTENT_ENCODING' || $upper === 'TRANSFER_ENCODING') {
                $_SERVER[$upper] = $value;
            } else {
                $_SERVER['HTTP_' . $upper] = $value;
            }
        }

        // Use the Engine's mapped BoundedRequest (clearing any prior cached instance) and inject raw body
        $app->clear('paymos._cached_bounded_request');
        $app->clear('paymos._start_dispatched');
        if ($rawBody !== '') {
            $req = $app->request();
            $req->body = $rawBody;
        }

        $baseObLevel = ob_get_level();
        ob_start();
        $echoed = '';
        try {
            $app->start();
        } finally {
            while (ob_get_level() > $baseObLevel) {
                $chunk = ob_get_clean();
                if (is_string($chunk)) {
                    $echoed = $chunk . $echoed;
                }
            }
        }

        $resp = $app->response();

        return [
            'status'  => (int) $resp->status(),
            'headers' => $resp->headers(),
            'body'    => $resp->getBody(),
            'echoed'  => $echoed,
        ];
    }

    private function sampleWebhookBody(string $eventId = 'evt_flight_001', bool $isTest = true): string
    {
        return json_encode([
            'event_id'    => $eventId,
            'event_type'  => 'invoice.paid',
            'version'     => 1,
            'occurred_at' => 1700000000,
            'data'        => [
                'invoice_id'          => 'inv_flight_001',
                'status'              => 'paid',
                'is_test'             => $isTest,
                'applied_fee_percent' => 1.0,
                'payment'             => [
                    'currency' => 'USDT',
                    'network'  => 'TON',
                    'chain_id' => -239,
                    'expected' => '25.00',
                    'paid'     => '25.00',
                ],
            ],
        ], JSON_THROW_ON_ERROR);
    }

    private function buildWebhookEngine(
        string $secret,
        ?PaymosReplayStoreInterface $replayStore,
        ?string $expectedEnv,
        callable $handler,
        ?array $customHeaders = null,
        ?string $customRawBody = null
    ): Engine {
        $app = new Engine();
        $app->set('flight.handle_errors', false);

        $middleware = new PaymosWebhookMiddleware(
            app: $app,
            webhookSecret: $secret,
            previousWebhookSecret: null,
            toleranceSeconds: 300,
            expectedEnvironment: $expectedEnv,
            replayStore: $replayStore,
            replayTtlSeconds: 600,
            requireKnownEventType: true,
            maxBodyBytes: PaymosWebhookVerifier::MAX_BODY_BYTES,
            clock: static fn(): int => 1700000000,
            rawBodyResolver: $customRawBody !== null ? static fn(): string => $customRawBody : null,
            headersResolver: $customHeaders !== null ? static fn(): array => $customHeaders : null
        );

        $app->route('POST /webhooks/paymos', static function () use ($app, $handler): void {
            $handler($app->get(PaymosWebhookMiddleware::EVENT_VAR_KEY), $app);
        })->addMiddleware($middleware);

        return $app;
    }

    /**
     * @param array<string, mixed> $headers
     */
    private function assertProblemHeaders(array $headers): void
    {
        $lower = array_change_key_case($headers, CASE_LOWER);
        self::assertSame('application/problem+json; charset=utf-8', $lower['content-type'] ?? null);
        self::assertSame('no-store', $lower['cache-control'] ?? null);
        self::assertSame('nosniff', $lower['x-content-type-options'] ?? null);
    }

    public function testVerifiedDelivery200AndAfterSecretScrubbing(): void
    {
        $secret = implode('_', ['whsec', 'test', 'flightok99']);
        $body = $this->sampleWebhookBody('evt_ok_200', true);
        $sig = PaymosWebhookVerifier::buildSignatureHeader($secret, 1700000000, $body);
        $receivedEvent = null;

        $app = $this->buildWebhookEngine(
            $secret,
            new InMemoryReplayStore(),
            'sandbox',
            static function (array $event, Engine $app) use (&$receivedEvent, $secret): void {
                $receivedEvent = $event;
                // Intentionally reflect secret & signature header to prove after() scrubs them
                $app->response()->header('X-Webhook-Signature', 'leaked');
                $app->response()->header('X-Debug', "leak {$secret}");
                $app->json(['ok' => true, 'event_id' => $event['event_id'], 'leak' => $secret], 200);
            }
        );

        $res = $this->dispatchFlight(
            $app,
            'POST',
            '/webhooks/paymos',
            [
                'Content-Type'        => 'application/json; charset=utf-8',
                'X-Webhook-Signature' => $sig,
            ],
            $body
        );

        self::assertSame(200, $res['status']);
        self::assertIsArray($receivedEvent);
        self::assertSame('evt_ok_200', $receivedEvent['event_id']);
        self::assertStringNotContainsString($secret, $res['body']);
        self::assertStringNotContainsString($secret, json_encode($res['headers'], JSON_THROW_ON_ERROR));
        self::assertArrayNotHasKey('X-Webhook-Signature', $res['headers']);
    }

    public function testBadSignature401NeverInvokesHandler(): void
    {
        $secret = implode('_', ['whsec', 'test', 'flight401']);
        $body = $this->sampleWebhookBody('evt_bad_sig', true);
        $handlerCalled = false;

        $app = $this->buildWebhookEngine(
            $secret,
            null,
            null,
            static function () use (&$handlerCalled): void {
                $handlerCalled = true;
            }
        );

        $res = $this->dispatchFlight(
            $app,
            'POST',
            '/webhooks/paymos',
            [
                'Content-Type'        => 'application/json',
                'X-Webhook-Signature' => 't=1700000000,v1=' . str_repeat('0', 64),
            ],
            $body
        );

        self::assertFalse($handlerCalled);
        self::assertSame(401, $res['status']);
        $this->assertProblemHeaders($res['headers']);
        $lower = array_change_key_case($res['headers'], CASE_LOWER);
        self::assertSame(PaymosWebhookVerifier::WWW_AUTHENTICATE, $lower['www-authenticate'] ?? null);

        $decoded = json_decode($res['body'], true, 16, JSON_THROW_ON_ERROR);
        self::assertSame(401, $decoded['status']);
        self::assertSame('invalid_signature', $decoded['code']);
    }

    public function testNonPostAndMethodOverride405WithAllowPost(): void
    {
        $secret = implode('_', ['whsec', 'test', 'flight405']);
        $body = $this->sampleWebhookBody('evt_405', true);
        $sig = PaymosWebhookVerifier::buildSignatureHeader($secret, 1700000000, $body);

        // 1) Plain GET /webhooks/paymos -> 405 RFC 9457 + Allow: POST
        $called = false;
        $appGet = $this->buildWebhookEngine($secret, null, null, static function () use (&$called): void {
            $called = true;
        });
        $resGet = $this->dispatchFlight($appGet, 'GET', '/webhooks/paymos', [], '');
        self::assertFalse($called);
        self::assertSame(405, $resGet['status']);
        $this->assertProblemHeaders($resGet['headers']);
        self::assertSame('POST', array_change_key_case($resGet['headers'], CASE_LOWER)['allow'] ?? null);

        // 2) GET spoofed as POST via X-HTTP-Method-Override: POST -> 405 RFC 9457 + Allow: POST
        $appSpoof = $this->buildWebhookEngine($secret, null, null, static function () use (&$called): void {
            $called = true;
        });
        $resSpoof = $this->dispatchFlight(
            $appSpoof,
            'GET',
            '/webhooks/paymos',
            [
                'X-HTTP-Method-Override' => 'POST',
                'Content-Type'           => 'application/json',
                'X-Webhook-Signature'    => $sig,
            ],
            $body
        );
        self::assertFalse($called);
        self::assertSame(405, $resSpoof['status']);
        $this->assertProblemHeaders($resSpoof['headers']);
        self::assertSame('POST', array_change_key_case($resSpoof['headers'], CASE_LOWER)['allow'] ?? null);

        // 3) POST with X-HTTP-Method-Override: DELETE -> 405 RFC 9457 + Allow: POST
        $appOverride = $this->buildWebhookEngine($secret, null, null, static function () use (&$called): void {
            $called = true;
        });
        $resOverride = $this->dispatchFlight(
            $appOverride,
            'POST',
            '/webhooks/paymos',
            [
                'X-HTTP-Method-Override' => 'DELETE',
                'Content-Type'           => 'application/json',
                'X-Webhook-Signature'    => $sig,
            ],
            $body
        );
        self::assertFalse($called);
        self::assertSame(405, $resOverride['status']);
        $this->assertProblemHeaders($resOverride['headers']);
        self::assertSame('POST', array_change_key_case($resOverride['headers'], CASE_LOWER)['allow'] ?? null);

        // 4) [H-01] OPTIONS /webhooks/paymos on BOTH Option B (->addMiddleware) and mountWebhookRoute -> 405 + Allow: POST (NOT 204!)
        $appOptB = $this->buildWebhookEngine($secret, null, null, static function () use (&$called): void {
            $called = true;
        });
        $resOptB = $this->dispatchFlight($appOptB, 'OPTIONS', '/webhooks/paymos', [], '');
        self::assertFalse($called);
        self::assertSame(405, $resOptB['status']);
        $this->assertProblemHeaders($resOptB['headers']);
        self::assertSame('POST', array_change_key_case($resOptB['headers'], CASE_LOWER)['allow'] ?? null);

        $appOptMount = new Engine();
        $appOptMount->set('flight.handle_errors', false);
        $mwOptMount = new PaymosWebhookMiddleware(app: $appOptMount, webhookSecret: $secret, clock: static fn(): int => 1700000000);
        PaymosFlightPlugin::mountWebhookRoute($appOptMount, '/webhooks/paymos', $mwOptMount, static function () use (&$called): void {
            $called = true;
        });
        $resOptMount = $this->dispatchFlight($appOptMount, 'OPTIONS', '/webhooks/paymos', [], '');
        self::assertFalse($called);
        self::assertSame(405, $resOptMount['status']);
        $this->assertProblemHeaders($resOptMount['headers']);
        self::assertSame('POST', array_change_key_case($resOptMount['headers'], CASE_LOWER)['allow'] ?? null);

        // 5) [H-01] POST with X-HTTP-Method-Override: OPTIONS -> 405 + Allow: POST (NOT 204!)
        $appOptOverride = $this->buildWebhookEngine($secret, null, null, static function () use (&$called): void {
            $called = true;
        });
        $resOptOverride = $this->dispatchFlight(
            $appOptOverride,
            'POST',
            '/webhooks/paymos',
            [
                'X-HTTP-Method-Override' => 'OPTIONS',
                'Content-Type'           => 'application/json',
                'X-Webhook-Signature'    => $sig,
            ],
            $body
        );
        self::assertFalse($called);
        self::assertSame(405, $resOptOverride['status']);
        $this->assertProblemHeaders($resOptOverride['headers']);
        self::assertSame('POST', array_change_key_case($resOptOverride['headers'], CASE_LOWER)['allow'] ?? null);
    }

    public function testOversize413BeforeUnsupportedMedia415AndBadContentTypeAndEncoding(): void
    {
        $secret = implode('_', ['whsec', 'test', 'flight413']);
        $body = $this->sampleWebhookBody('evt_415', true);
        $sig = PaymosWebhookVerifier::buildSignatureHeader($secret, 1700000000, $body);

        // Oversize > 1 MiB + text/plain + gzip MUST return 413 BEFORE 415
        $app413 = $this->buildWebhookEngine($secret, null, null, static function (): void {
        });
        $res413 = $this->dispatchFlight(
            $app413,
            'POST',
            '/webhooks/paymos',
            [
                'Content-Type'        => 'text/plain',
                'Content-Encoding'    => 'gzip',
                'X-Webhook-Signature' => $sig,
            ],
            str_repeat('X', PaymosWebhookVerifier::MAX_BODY_BYTES + 1)
        );
        self::assertSame(413, $res413['status']);
        $this->assertProblemHeaders($res413['headers']);

        // Bad Content-Type -> 415
        $appCt = $this->buildWebhookEngine($secret, null, null, static function (): void {
        });
        $resCt = $this->dispatchFlight(
            $appCt,
            'POST',
            '/webhooks/paymos',
            [
                'Content-Type'        => 'text/plain',
                'X-Webhook-Signature' => $sig,
            ],
            $body
        );
        self::assertSame(415, $resCt['status']);
        $this->assertProblemHeaders($resCt['headers']);

        // Non-identity Content-Encoding -> 415
        $appCe = $this->buildWebhookEngine($secret, null, null, static function (): void {
        });
        $resCe = $this->dispatchFlight(
            $appCe,
            'POST',
            '/webhooks/paymos',
            [
                'Content-Type'        => 'application/json',
                'Content-Encoding'    => 'gzip',
                'X-Webhook-Signature' => $sig,
            ],
            $body
        );
        self::assertSame(415, $resCe['status']);
        $this->assertProblemHeaders($resCe['headers']);
    }

    public function testDuplicateAndAliasHeader400AndEnvironmentMismatch400(): void
    {
        $secret = implode('_', ['whsec', 'test', 'flight400']);
        $body = $this->sampleWebhookBody('evt_400', true);
        $sig = PaymosWebhookVerifier::buildSignatureHeader($secret, 1700000000, $body);

        // Duplicate X-Webhook-Signature header via custom header pairs -> 400
        $appDup = $this->buildWebhookEngine(
            $secret,
            null,
            null,
            static function (): void {
            },
            [
                ['Content-Type', 'application/json'],
                ['X-Webhook-Signature', $sig],
                ['X-Webhook-Signature', $sig],
            ],
            $body
        );
        $resDup = $this->dispatchFlight($appDup, 'POST', '/webhooks/paymos', ['Content-Type' => 'application/json'], $body);
        self::assertSame(400, $resDup['status']);
        $this->assertProblemHeaders($resDup['headers']);
        self::assertSame('duplicate_signature_header', json_decode($resDup['body'], true, 16, JSON_THROW_ON_ERROR)['code']);

        // Alias header -> 400
        $aliasHeader = 'X-' . 'Paymos' . '-Signature';
        $appAlias = $this->buildWebhookEngine($secret, null, null, static function (): void {
        });
        $resAlias = $this->dispatchFlight(
            $appAlias,
            'POST',
            '/webhooks/paymos',
            [
                'Content-Type'        => 'application/json',
                'X-Webhook-Signature' => $sig,
                $aliasHeader          => $sig,
            ],
            $body
        );
        self::assertSame(400, $resAlias['status']);
        $this->assertProblemHeaders($resAlias['headers']);
        self::assertSame('unsupported_signature_header', json_decode($resAlias['body'], true, 16, JSON_THROW_ON_ERROR)['code']);

        // Environment mismatch (expected live, got is_test=true) -> 400
        $appEnv = $this->buildWebhookEngine($secret, null, 'live', static function (): void {
        });
        $resEnv = $this->dispatchFlight(
            $appEnv,
            'POST',
            '/webhooks/paymos',
            [
                'Content-Type'        => 'application/json',
                'X-Webhook-Signature' => $sig,
            ],
            $body
        );
        self::assertSame(400, $resEnv['status']);
        self::assertSame('environment_mismatch', json_decode($resEnv['body'], true, 16, JSON_THROW_ON_ERROR)['code']);
    }

    public function testFileReplayStore409NamespaceScopingAndMountWebhookRouteRollback(): void
    {
        $secret = implode('_', ['whsec', 'test', 'flight409']);
        $now = 1700000000;
        $clock = static function () use (&$now): int {
            return $now;
        };
        $replayStore = new FileReplayStore($this->tempDir, $clock);

        if (DIRECTORY_SEPARATOR === '/') {
            clearstatcache(true, $this->tempDir);
            self::assertSame(0700, fileperms($this->tempDir) & 0777);
        }

        $bodyTest = $this->sampleWebhookBody('evt_shared_id', true);
        $sigTest = PaymosWebhookVerifier::buildSignatureHeader($secret, $now, $bodyTest);

        // 1) Handler throws on first attempt -> mountWebhookRoute rolls back replay key so retry succeeds!
        $attempt = 0;
        $app = new Engine();
        $app->set('flight.handle_errors', false);
        $mw = new PaymosWebhookMiddleware(
            app: $app,
            webhookSecret: $secret,
            replayStore: $replayStore,
            replayTtlSeconds: 300,
            clock: $clock
        );
        PaymosFlightPlugin::mountWebhookRoute(
            $app,
            '/webhooks/paymos',
            $mw,
            static function (array $event, Engine $engine) use (&$attempt): void {
                $attempt++;
                if ($attempt === 1) {
                    throw new RuntimeException('Transient database error');
                }
                if ($attempt === 2) {
                    $engine->response()->status(503)->write('retry later');

                    return;
                }
                $engine->json(['accepted' => $event['event_id']], 200);
            }
        );

        // Attempt 1 throws -> replay rolled back
        try {
            $this->dispatchFlight(
                $app,
                'POST',
                '/webhooks/paymos',
                ['Content-Type' => 'application/json', 'X-Webhook-Signature' => $sigTest],
                $bodyTest
            );
            self::fail('Expected RuntimeException from handler on attempt 1');
        } catch (RuntimeException $e) {
            self::assertSame('Transient database error', $e->getMessage());
        }

        // Attempt 2 returns 503 -> replay rolled back automatically
        $app2 = new Engine();
        $app2->set('flight.handle_errors', false);
        $mw2 = new PaymosWebhookMiddleware(app: $app2, webhookSecret: $secret, replayStore: $replayStore, replayTtlSeconds: 300, clock: $clock);
        PaymosFlightPlugin::mountWebhookRoute($app2, '/webhooks/paymos', $mw2, static function (array $event, Engine $engine) use (&$attempt): void {
            $attempt++;
            $engine->response()->status(503)->write('retry later');
        });
        $res503 = $this->dispatchFlight(
            $app2,
            'POST',
            '/webhooks/paymos',
            ['Content-Type' => 'application/json', 'X-Webhook-Signature' => $sigTest],
            $bodyTest
        );
        self::assertSame(503, $res503['status']);

        // Attempt 3 succeeds with 200 and commits replay lock
        $app3 = new Engine();
        $app3->set('flight.handle_errors', false);
        $mw3 = new PaymosWebhookMiddleware(app: $app3, webhookSecret: $secret, replayStore: $replayStore, replayTtlSeconds: 300, clock: $clock);
        PaymosFlightPlugin::mountWebhookRoute($app3, '/webhooks/paymos', $mw3, static function (array $event, Engine $engine): void {
            $engine->json(['accepted' => $event['event_id']], 200);
        });
        $res200 = $this->dispatchFlight(
            $app3,
            'POST',
            '/webhooks/paymos',
            ['Content-Type' => 'application/json', 'X-Webhook-Signature' => $sigTest],
            $bodyTest
        );
        self::assertSame(200, $res200['status']);

        // Attempt 4 with same test:<event_id> -> 409 Conflict!
        $app4 = new Engine();
        $app4->set('flight.handle_errors', false);
        $mw4 = new PaymosWebhookMiddleware(app: $app4, webhookSecret: $secret, replayStore: $replayStore, replayTtlSeconds: 300, clock: $clock);
        PaymosFlightPlugin::mountWebhookRoute($app4, '/webhooks/paymos', $mw4, static function (): void {
            self::fail('Duplicate replay must never reach handler');
        });
        $res409 = $this->dispatchFlight(
            $app4,
            'POST',
            '/webhooks/paymos',
            ['Content-Type' => 'application/json', 'X-Webhook-Signature' => $sigTest],
            $bodyTest
        );
        self::assertSame(409, $res409['status']);
        $this->assertProblemHeaders($res409['headers']);
        self::assertSame('duplicate_event', json_decode($res409['body'], true, 16, JSON_THROW_ON_ERROR)['code']);

        // Same event_id in LIVE namespace (live:evt_shared_id) must NOT collide with test:evt_shared_id!
        $bodyLive = $this->sampleWebhookBody('evt_shared_id', false);
        $sigLive = PaymosWebhookVerifier::buildSignatureHeader($secret, $now, $bodyLive);
        $appLive = new Engine();
        $appLive->set('flight.handle_errors', false);
        $mwLive = new PaymosWebhookMiddleware(app: $appLive, webhookSecret: $secret, replayStore: $replayStore, replayTtlSeconds: 300, clock: $clock);
        PaymosFlightPlugin::mountWebhookRoute($appLive, '/webhooks/paymos', $mwLive, static function (array $event, Engine $engine): void {
            $engine->json(['accepted_live' => $event['event_id']], 200);
        });
        $resLive = $this->dispatchFlight(
            $appLive,
            'POST',
            '/webhooks/paymos',
            ['Content-Type' => 'application/json', 'X-Webhook-Signature' => $sigLive],
            $bodyLive
        );
        self::assertSame(200, $resLive['status']);

        // After TTL expires, replay store accepts the event again
        $now += 301;
        $sigAfterTtl = PaymosWebhookVerifier::buildSignatureHeader($secret, $now, $bodyTest);
        $appTtl = new Engine();
        $appTtl->set('flight.handle_errors', false);
        $mwTtl = new PaymosWebhookMiddleware(app: $appTtl, webhookSecret: $secret, replayStore: $replayStore, replayTtlSeconds: 300, clock: $clock);
        PaymosFlightPlugin::mountWebhookRoute($appTtl, '/webhooks/paymos', $mwTtl, static function (array $event, Engine $engine): void {
            $engine->json(['accepted_after_ttl' => $event['event_id']], 200);
        });
        $resTtl = $this->dispatchFlight(
            $appTtl,
            'POST',
            '/webhooks/paymos',
            ['Content-Type' => 'application/json', 'X-Webhook-Signature' => $sigAfterTtl],
            $bodyTest
        );
        self::assertSame(200, $resTtl['status']);
    }

    public function testPaymosFlightPluginRegisterHelpers(): void
    {
        $secret = implode('_', ['whsec', 'test', 'reghelper99']);
        $config = new PaymosConfig(
            apiKey: 'pk_test_reg_key',
            apiSecret: 'sk_test_reg_secret',
            projectId: 'prj_reg01',
            webhookSecret: $secret,
            expectedWebhookEnvironment: 'sandbox'
        );

        $app = new Engine();
        PaymosFlightPlugin::register($app, $config, null, null, static fn(): int => 1700000000);

        self::assertInstanceOf(PaymosClient::class, $app->paymos());
        self::assertSame($app->paymos(), $app->paymosClient());

        // paymosVerifyWebhook() verifies explicit raw payload & signature
        $body = $this->sampleWebhookBody('evt_helper_1', true);
        $sig = PaymosWebhookVerifier::buildSignatureHeader($secret, 1700000000, $body);
        $verified = $app->paymosVerifyWebhook($body, $sig, 1700000000);
        self::assertSame('evt_helper_1', $verified['event_id']);

        // paymosProblem() emits strict RFC 9457 headers & scrubs active secrets
        $problem = $app->paymosProblem(422, 'validation', "Invalid payload containing {$secret} and sk_test_reg_secret");
        self::assertSame(422, $problem->getStatus());
        self::assertSame(422, $app->response()->status());
        $this->assertProblemHeaders($app->response()->headers());
        $respBody = $app->response()->getBody();
        self::assertStringNotContainsString($secret, $respBody);
        self::assertStringNotContainsString('sk_test_reg_secret', $respBody);
        self::assertSame('validation', json_decode($respBody, true, 16, JSON_THROW_ON_ERROR)['code']);

        // __debugInfo() on PaymosConfig, PaymosClient, and PaymosWebhookMiddleware never leaks raw secrets
        $mw = PaymosWebhookMiddleware::fromConfig($app, $config, new InMemoryReplayStore());
        foreach ([$config->__debugInfo(), $app->paymos()->__debugInfo(), $mw->__debugInfo()] as $dbg) {
            $dump = json_encode($dbg, JSON_THROW_ON_ERROR);
            self::assertStringNotContainsString($secret, $dump);
            self::assertStringNotContainsString('sk_test_reg_secret', $dump);
        }

        // InMemoryReplayStore TTL, lease-token ownership ([C-05]), & eviction-tail refresh ([L-01])
        $now = 1700000000;
        $store = new InMemoryReplayStore(2, static function () use (&$now): int {
            return $now;
        });
        $tok1 = 'lease_token_mem_0001';
        $tok1b = 'lease_token_mem_001b';
        $tok1c = 'lease_token_mem_001c';
        $tok2 = 'lease_token_mem_0002';
        $tok2New = 'lease_token_mem_002n';
        $tok3 = 'lease_token_mem_0003';
        $tokDup = 'lease_token_mem_dupp';
        self::assertTrue($store->acquire('live:evt_1', 60, $tok1));
        self::assertFalse($store->acquire('live:evt_1', 60, $tok2));
        // Wrong or null lease token MUST NOT release active lease
        $store->release('live:evt_1', null);
        $store->release('live:evt_1', 'lease_token_wrong_99');
        self::assertFalse($store->acquire('live:evt_1', 60, $tok2));
        // Short (<16 chars) lease token rejected
        try {
            $store->acquire('live:evt_short', 60, 'short');
            self::fail('Expected InvalidArgumentException for short lease token');
        } catch (InvalidArgumentException) {
            $this->addToAssertionCount(1);
        }
        // Matching lease token releases cleanly
        $store->release('live:evt_1', $tok1);
        self::assertTrue($store->acquire('live:evt_1', 10, $tok1b));
        self::assertTrue($store->acquire('live:evt_2', 100, $tok2));
        // [L-01] Expire evt_1 and re-acquire -> must move to tail so evt_2 is evicted next!
        $now += 20;
        self::assertTrue($store->acquire('live:evt_1', 100, $tok1c));
        self::assertTrue($store->acquire('live:evt_3', 100, $tok3)); // evicts oldest (evt_2)
        self::assertSame(2, $store->count());
        self::assertFalse($store->acquire('live:evt_1', 100, $tokDup));
        self::assertFalse($store->acquire('live:evt_3', 100, $tokDup));
        self::assertTrue($store->acquire('live:evt_2', 100, $tok2New));
    }

    public function testBoundedRequestStreamsCapWithoutEagerJsonDecodeAndNoArgHelper(): void
    {
        $secret = implode('_', ['whsec', 'test', 'bounded99']);
        $bigFile = sys_get_temp_dir() . '/paymos_big_body_' . getmypid() . '_' . bin2hex(random_bytes(4)) . '.json';
        $this->tempFiles[] = $bigFile;
        $oversizeLen = PaymosWebhookVerifier::MAX_BODY_BYTES + 200000;
        file_put_contents($bigFile, '{"pad":"' . str_repeat('A', $oversizeLen - 10) . '"}');

        $_SERVER = [
            'REQUEST_METHOD' => 'POST',
            'REQUEST_URI'    => '/webhooks/paymos',
            'SCRIPT_NAME'    => '/index.php',
            'CONTENT_TYPE'   => 'application/json',
        ];
        $_GET = [];
        $_POST = [];

        // [C-04] BoundedRequest defers reading & skips eager json_decode on webhook routes
        $req = new BoundedRequest(
            [],
            PaymosWebhookVerifier::MAX_BODY_BYTES,
            static fn(string $u): bool => $u === '/webhooks/paymos',
            $bigFile
        );
        self::assertSame('', $req->body);
        self::assertSame([], $req->data->getData());
        self::assertFalse($req->isBodyTruncated());

        // Bounded read stops at exactly MAX_BODY_BYTES + 1 bytes (never reads full 1.2 MiB file)
        $chunked = $req->readBoundedBody(PaymosWebhookVerifier::MAX_BODY_BYTES);
        self::assertSame(PaymosWebhookVerifier::MAX_BODY_BYTES + 1, strlen($chunked));
        self::assertTrue($req->isBodyTruncated());

        // End-to-end through real Flight Engine with BoundedRequest backed by bigFile -> 413 BEFORE 415
        $app = new Engine();
        $app->set('flight.handle_errors', false);
        $mw = new PaymosWebhookMiddleware(app: $app, webhookSecret: $secret, clock: static fn(): int => 1700000000);
        PaymosFlightPlugin::mountWebhookRoute($app, '/webhooks/paymos', $mw, static function (): void {
            self::fail('Oversize webhook must never invoke handler');
        });

        $_SERVER = [
            'REQUEST_METHOD'          => 'POST',
            'REQUEST_URI'             => '/webhooks/paymos',
            'SCRIPT_NAME'             => '/index.php',
            'SERVER_NAME'             => 'localhost',
            'HTTP_HOST'               => 'localhost',
            'SERVER_PROTOCOL'         => 'HTTP/1.1',
            'CONTENT_TYPE'            => 'text/plain',
            'CONTENT_ENCODING'        => 'gzip',
            'HTTP_X_WEBHOOK_SIGNATURE'=> 't=1700000000,v1=' . str_repeat('a', 64),
        ];
        $bigReq = null;
        $app->map('request', static function () use (&$bigReq, $bigFile): BoundedRequest {
            if ($bigReq === null) {
                $bigReq = new BoundedRequest(
                    [],
                    PaymosWebhookVerifier::MAX_BODY_BYTES,
                    static fn(string $u): bool => $u === '/webhooks/paymos',
                    $bigFile
                );
            }

            return $bigReq;
        });

        $baseOb = ob_get_level();
        ob_start();
        try {
            $app->start();
        } finally {
            while (ob_get_level() > $baseOb) {
                ob_end_clean();
            }
        }
        self::assertSame(413, $app->response()->status());
        $this->assertProblemHeaders($app->response()->headers());

        // [C-04] & [M-02] No-arg $app->paymosVerifyWebhook() runs full HTTP framing + bounded body read
        $validBody = $this->sampleWebhookBody('evt_noarg_1', true);
        $validSig = PaymosWebhookVerifier::buildSignatureHeader($secret, 1700000000, $validBody);
        $validFile = sys_get_temp_dir() . '/paymos_valid_body_' . getmypid() . '_' . bin2hex(random_bytes(4)) . '.json';
        $this->tempFiles[] = $validFile;
        file_put_contents($validFile, $validBody);

        $appHelper = new Engine();
        $cfg = new PaymosConfig(webhookSecret: $secret, expectedWebhookEnvironment: 'sandbox');
        PaymosFlightPlugin::register($appHelper, $cfg, null, null, static fn(): int => 1700000000);
        $_SERVER = [
            'REQUEST_METHOD'           => 'POST',
            'REQUEST_URI'              => '/custom-hook',
            'SCRIPT_NAME'              => '/index.php',
            'CONTENT_TYPE'             => 'application/json',
            'HTTP_X_WEBHOOK_SIGNATURE' => $validSig,
        ];
        $validReq = null;
        $appHelper->map('request', static function () use (&$validReq, $validFile): BoundedRequest {
            if ($validReq === null) {
                $validReq = new BoundedRequest(
                    [],
                    PaymosWebhookVerifier::MAX_BODY_BYTES,
                    static fn(string $u): bool => true,
                    $validFile
                );
            }

            return $validReq;
        });
        $verified = $appHelper->paymosVerifyWebhook();
        self::assertSame('evt_noarg_1', $verified['event_id']);

        // Rejects non-POST via no-arg paymosVerifyWebhook()
        $_SERVER['REQUEST_METHOD'] = 'GET';
        $validReq = null;
        try {
            $appHelper->paymosVerifyWebhook();
            self::fail('Expected 405 on GET via no-arg paymosVerifyWebhook');
        } catch (WebhookVerificationException $e) {
            self::assertSame(405, $e->getHttpStatus());
        }
    }

    public function testOptionBRollbackHaltScrubCommitted2xxPreservationAndAfterFidelity(): void
    {
        $secret = implode('_', ['whsec', 'test', 'optb/99+secret']);
        $body = $this->sampleWebhookBody('evt_optb_1', true);
        $sig = PaymosWebhookVerifier::buildSignatureHeader($secret, 1700000000, $body);
        $store = new InMemoryReplayStore(100, static fn(): int => 1700000000);

        // 1) [H-02] Option B (->addMiddleware()) handler throws -> replay rolled back!
        $appThrow = $this->buildWebhookEngine($secret, $store, 'sandbox', static function (): void {
            throw new RuntimeException('Option B failure');
        });
        try {
            $this->dispatchFlight(
                $appThrow,
                'POST',
                '/webhooks/paymos',
                ['Content-Type' => 'application/json', 'X-Webhook-Signature' => $sig],
                $body
            );
            self::fail('Expected RuntimeException');
        } catch (RuntimeException $e) {
            self::assertSame('Option B failure', $e->getMessage());
        }

        // 2) [H-02] Handler calls $app->halt(503, ...) -> replay rolled back + secret scrubbed from body & headers!
        $appHalt = $this->buildWebhookEngine($secret, $store, 'sandbox', static function (array $event, Engine $app) use ($secret): void {
            $app->response()->header('X-Trace', "err {$secret}");
            $app->halt(503, "upstream down: {$secret}", false);
        });
        $resHalt = $this->dispatchFlight(
            $appHalt,
            'POST',
            '/webhooks/paymos',
            ['Content-Type' => 'application/json', 'X-Webhook-Signature' => $sig],
            $body
        );
        self::assertSame(503, $resHalt['status']);
        self::assertStringNotContainsString($secret, $resHalt['body']);
        self::assertStringNotContainsString($secret, json_encode($resHalt['headers'], JSON_THROW_ON_ERROR));

        // 3) [H-03] after() preserves \n/\r/\t, benign {"received":true,"token":"USDT"}, multi-value Set-Cookie,
        //           and scrubs raw/JSON-escaped/URL-encoded/Base64 active secrets + Paymos prefixes
        $appAfter = $this->buildWebhookEngine($secret, $store, 'sandbox', static function (array $event, Engine $app) use ($secret): void {
            $app->response()->header([
                'Set-Cookie' => ['a=1; HttpOnly', 'b=2; leak=' . rawurlencode($secret)],
            ]);
            $app->response()->status(200);
            $app->response()->header('Content-Type', 'application/json; charset=utf-8');
            $payload = json_encode([
                'received' => true,
                'token'    => 'USDT',
                'notes'    => "line1\nline2\r\n\ttab",
                'masked'   => 'pk_test_****',
                'raw'      => $secret,
                'b64'      => base64_encode($secret),
                'url'      => rawurlencode($secret),
                'auth'     => 'Authorization: HMAC-SHA256 pk_test_key:sig123456',
            ], JSON_THROW_ON_ERROR);
            $app->response()->write($payload . "\n");
        });
        $resAfter = $this->dispatchFlight(
            $appAfter,
            'POST',
            '/webhooks/paymos',
            ['Content-Type' => 'application/json', 'X-Webhook-Signature' => $sig],
            $body
        );
        self::assertSame(200, $resAfter['status']);
        self::assertStringEndsWith("\n", $resAfter['body'], 'Trailing newline must be preserved');
        $decodedAfter = json_decode($resAfter['body'], true, 16, JSON_THROW_ON_ERROR);
        self::assertTrue($decodedAfter['received']);
        self::assertSame('USDT', $decodedAfter['token'], 'Benign token field must NOT be scrubbed');
        self::assertSame("line1\nline2\r\n\ttab", $decodedAfter['notes'], 'Newlines and tabs must be preserved');
        self::assertSame('pk_test_****', $decodedAfter['masked'], 'Masked pk_test_**** must be preserved');
        self::assertStringNotContainsString($secret, $resAfter['body']);
        self::assertStringNotContainsString(base64_encode($secret), $resAfter['body']);
        self::assertStringNotContainsString(rawurlencode($secret), $resAfter['body']);
        self::assertStringNotContainsString('sig123456', $resAfter['body']);
        self::assertIsArray($resAfter['headers']['Set-Cookie'] ?? null, 'Multi-value Set-Cookie must stay an array');
        self::assertCount(2, $resAfter['headers']['Set-Cookie']);
        self::assertStringNotContainsString(rawurlencode($secret), $resAfter['headers']['Set-Cookie'][1]);

        // [M-02] Request-scoped webhook vars MUST be cleared after start()
        self::assertFalse($appAfter->has(PaymosWebhookMiddleware::EVENT_VAR_KEY));
        self::assertFalse($appAfter->has(PaymosWebhookMiddleware::ACTIVE_MIDDLEWARE_VAR_KEY));

        // 4) [H-03] Binary response (image/png) is NOT corrupted by after()
        $pngBytes = "\x89PNG\r\n\x1A\n" . $secret . "\x00\xFF";
        $bodyBin = $this->sampleWebhookBody('evt_bin_1', true);
        $sigBin = PaymosWebhookVerifier::buildSignatureHeader($secret, 1700000000, $bodyBin);
        $appBin = $this->buildWebhookEngine($secret, null, 'sandbox', static function (array $event, Engine $app) use ($pngBytes): void {
            $app->response()->status(200)->header('Content-Type', 'image/png')->write($pngBytes);
        });
        $resBin = $this->dispatchFlight(
            $appBin,
            'POST',
            '/webhooks/paymos',
            ['Content-Type' => 'application/json', 'X-Webhook-Signature' => $sigBin],
            $bodyBin
        );
        self::assertSame($pngBytes, $resBin['body']);

        // 5) [H-02] Handler commits & sends 200 then throws -> replay lease PRESERVED (409 on retry!)
        $bodySent = $this->sampleWebhookBody('evt_committed_200', true);
        $sigSent = PaymosWebhookVerifier::buildSignatureHeader($secret, 1700000000, $bodySent);
        $appSent = $this->buildWebhookEngine($secret, $store, 'sandbox', static function (array $event, Engine $app): void {
            $app->json(['ok' => true], 200);
            $app->response()->send();
            throw new RuntimeException('Post-send telemetry failure');
        });
        try {
            $this->dispatchFlight(
                $appSent,
                'POST',
                '/webhooks/paymos',
                ['Content-Type' => 'application/json', 'X-Webhook-Signature' => $sigSent],
                $bodySent
            );
            self::fail('Expected RuntimeException after send');
        } catch (RuntimeException $e) {
            self::assertSame('Post-send telemetry failure', $e->getMessage());
        }
        $appDupAfterSent = $this->buildWebhookEngine($secret, $store, 'sandbox', static function (): void {
            self::fail('Committed 200 replay lease must block duplicate');
        });
        $resDupAfterSent = $this->dispatchFlight(
            $appDupAfterSent,
            'POST',
            '/webhooks/paymos',
            ['Content-Type' => 'application/json', 'X-Webhook-Signature' => $sigSent],
            $bodySent
        );
        self::assertSame(409, $resDupAfterSent['status']);
    }

    public function testFileReplayStoreHardeningSymlinkLeaseTokenPruningAndMismatchedEngine(): void
    {
        $now = 1700000000;
        $clock = static function () use (&$now): int {
            return $now;
        };

        // [C-05] Lease token ownership + maxEntries + pruneExpired on FileReplayStore
        $fileStore = new FileReplayStore($this->tempDir, $clock, 2, 1);
        $leaseA = 'file_lease_token_AAAA';
        $leaseB = 'file_lease_token_BBBB';
        $leaseC = 'file_lease_token_CCCC';
        $leaseD = 'file_lease_token_DDDD';
        $leaseE = 'file_lease_token_EEEE';
        $leaseSym = 'file_lease_token_SYML';
        self::assertTrue($fileStore->acquire('live:evt_f1', 10, $leaseA));
        self::assertFalse($fileStore->acquire('live:evt_f1', 10, $leaseB));
        // Wrong or null lease token MUST NOT release active file lease
        $fileStore->release('live:evt_f1', null);
        $fileStore->release('live:evt_f1', 'file_lease_token_WRNG');
        self::assertFalse($fileStore->acquire('live:evt_f1', 10, $leaseB));
        // Exact token releases
        $fileStore->release('live:evt_f1', $leaseA);
        self::assertTrue($fileStore->acquire('live:evt_f1', 10, $leaseC));
        self::assertTrue($fileStore->acquire('live:evt_f2', 100, $leaseD));

        // After evt_f1 expires, pruneExpired() frees space so evt_f3 fits within maxEntries=2
        $now += 20;
        self::assertSame(1, $fileStore->pruneExpired());
        self::assertTrue($fileStore->acquire('live:evt_f3', 100, $leaseE));

        // [C-05] Symlink rejection on POSIX (directory symlink & entry symlink)
        if (DIRECTORY_SEPARATOR === '/' && function_exists('symlink')) {
            $linkDir = sys_get_temp_dir() . '/paymos_link_dir_' . getmypid() . '_' . bin2hex(random_bytes(4));
            $this->tempFiles[] = $linkDir;
            symlink($this->tempDir, $linkDir);
            try {
                new FileReplayStore($linkDir, $clock);
                self::fail('Expected InvalidArgumentException when replay directory is a symlink');
            } catch (InvalidArgumentException) {
                $this->addToAssertionCount(1);
            }

            $victim = sys_get_temp_dir() . '/paymos_victim_' . getmypid() . '_' . bin2hex(random_bytes(4));
            $this->tempFiles[] = $victim;
            file_put_contents($victim, 'keep-me');
            $entryPath = $this->tempDir . '/' . hash('sha256', 'live:evt_symlink') . '.lock';
            symlink($victim, $entryPath);
            try {
                $fileStore->acquire('live:evt_symlink', 60, $leaseSym);
                self::fail('Expected RuntimeException when replay entry is a symlink');
            } catch (RuntimeException) {
                $this->addToAssertionCount(1);
            }
            self::assertSame('keep-me', file_get_contents($victim));
            @unlink($entryPath);
        }

        // [M-02] mountWebhookRoute() rejects middleware constructed for a different Engine
        $engineA = new Engine();
        $engineB = new Engine();
        $mwA = new PaymosWebhookMiddleware(app: $engineA, webhookSecret: implode('_', ['whsec', 'test', 'engA']));
        try {
            PaymosFlightPlugin::mountWebhookRoute($engineB, '/webhooks/paymos', $mwA, static function (): void {
            });
            self::fail('Expected InvalidArgumentException when middleware belongs to another Engine');
        } catch (InvalidArgumentException) {
            $this->addToAssertionCount(1);
        }

        // [M-03] extractServerHeaders() preserves distinct values while deduplicating exact CGI/HTTP duplicates
        $_SERVER = [
            'CONTENT_TYPE'             => 'application/json',
            'HTTP_CONTENT_TYPE'        => 'application/json',
            'HTTP_X_WEBHOOK_SIGNATURE' => ['sig1', 'sig2'],
        ];
        $engineHdr = new Engine();
        $extracted = PaymosWebhookMiddleware::extractServerHeaders($engineHdr);
        $sigCount = 0;
        $ctCount = 0;
        foreach ($extracted as [$hName, $hVal]) {
            if (strtolower($hName) === 'x-webhook-signature') {
                $sigCount++;
            }
            if (strtolower($hName) === 'content-type') {
                $ctCount++;
            }
        }
        self::assertSame(2, $sigCount);
        self::assertSame(1, $ctCount);
    }

    public function testFileReplayStoreCapacityOver512FullPruneLockedSkipAndPostVerifyChmod(): void
    {
        $now = 1700000000;
        $clock = static function () use (&$now): int {
            return $now;
        };

        // [R2-H-01] 600 expired files (>512 periodic limit) MUST be freed by capacity-exhausted fullScan prune
        $capDir = $this->tempDir . '_cap600';
        $this->tempFiles[] = $capDir;
        $store = new FileReplayStore($capDir, $clock, 600, 10000);
        try {
            for ($i = 0; $i < 600; $i++) {
                $tok = sprintf('cap_lease_token_%05d', $i);
                self::assertTrue($store->acquire("live:evt_cap_{$i}", 10, $tok));
            }
            // All 600 expire -> 601st acquire triggers fullScan prune past 512 and succeeds!
            $now += 20;
            self::assertTrue($store->acquire('live:evt_cap_600', 100, 'cap_lease_token_00600'));
            $remaining = glob($capDir . '/*.lock') ?: [];
            self::assertCount(1, $remaining);

            // [R2-H-01] pruneExpired() MUST NOT unlink a file whose LOCK_EX is held by another worker
            $lockedKey = 'live:evt_locked_by_peer';
            self::assertTrue($store->acquire($lockedKey, 5, 'cap_lease_token_lock1'));
            $lockedPath = $capDir . '/' . hash('sha256', $lockedKey) . '.lock';
            $peerFh = fopen($lockedPath, 'r+b');
            self::assertIsResource($peerFh);
            self::assertTrue(flock($peerFh, LOCK_EX | LOCK_NB));
            $now += 10; // expired, but peer holds LOCK_EX
            try {
                self::assertSame(0, $store->pruneExpired($now, null, true));
                self::assertFileExists($lockedPath);
            } finally {
                flock($peerFh, LOCK_UN);
                fclose($peerFh);
            }
            // Once unlocked, pruneExpired() unlinks it under LOCK_EX cleanly
            self::assertSame(1, $store->pruneExpired($now, null, true));
            self::assertFileDoesNotExist($lockedPath);

            // [R2-L-01] Regular entry is 0600, and rejected symlink target's mode is NEVER chmodded
            if (DIRECTORY_SEPARATOR === '/' && function_exists('symlink')) {
                $victim = sys_get_temp_dir() . '/paymos_r2_chmod_' . getmypid() . '_' . bin2hex(random_bytes(4));
                $this->tempFiles[] = $victim;
                file_put_contents($victim, 'keep');
                chmod($victim, 0644);
                $symEntry = $capDir . '/' . hash('sha256', 'live:evt_chmod_sym') . '.lock';
                symlink($victim, $symEntry);
                try {
                    $store->acquire('live:evt_chmod_sym', 60, 'cap_lease_token_symlk');
                    self::fail('Expected symlink rejection');
                } catch (RuntimeException) {
                    $this->addToAssertionCount(1);
                }
                clearstatcache(true, $victim);
                self::assertSame(0644, fileperms($victim) & 0777, 'Symlink target permissions must never be chmodded');
                @unlink($symEntry);
            }
        } finally {
            foreach (glob($capDir . '/*') ?: [] as $f) {
                @unlink($f);
            }
            @rmdir($capDir);
        }
    }

    public function testSecondStartKeepsBoundedRequestSubdirectoryRoutingAndMethodOverrideRestore(): void
    {
        $secret = implode('_', ['whsec', 'test', 'persist99']);
        $config = new PaymosConfig(webhookSecret: $secret, expectedWebhookEnvironment: 'sandbox');

        $app = new Engine();
        $app->set('flight.handle_errors', false);
        PaymosFlightPlugin::register($app, $config, null, null, static fn(): int => 1700000000);
        $mw = PaymosWebhookMiddleware::fromConfig($app, $config, null, static fn(): int => 1700000000);

        $seenClasses = [];
        $seenMethods = [];
        PaymosFlightPlugin::mountWebhookRoute(
            $app,
            '/webhooks/paymos',
            $mw,
            static function (array $event, Engine $engine) use (&$seenClasses): void {
                $seenClasses[] = get_class($engine->request());
                $engine->json(['ok' => $event['event_id']], 200);
            }
        );
        $app->route('DELETE /items/@id', static function (string $id) use ($app, &$seenClasses, &$seenMethods): void {
            $seenClasses[] = get_class($app->request());
            $seenMethods[] = $app->request()->method;
            $app->json(['deleted' => $id], 200);
        });

        // [R2-H-04] & [R2-M-02] Run 1: subdirectory deployment `/shop/index.php` -> `/shop/webhooks/paymos`
        Request::$allowMethodOverride = true;
        $body1 = $this->sampleWebhookBody('evt_persist_1', true);
        $sig1 = PaymosWebhookVerifier::buildSignatureHeader($secret, 1700000000, $body1);
        $_SERVER = [
            'REQUEST_METHOD'           => 'POST',
            'REQUEST_URI'              => '/shop/webhooks/paymos',
            'SCRIPT_NAME'              => '/shop/index.php',
            'SERVER_NAME'              => 'localhost',
            'HTTP_HOST'                => 'localhost',
            'SERVER_PROTOCOL'          => 'HTTP/1.1',
            'CONTENT_TYPE'             => 'application/json',
            'HTTP_X_WEBHOOK_SIGNATURE' => $sig1,
        ];
        $_GET = [];
        $_POST = [];
        $_REQUEST = [];
        $req1 = $app->request();
        self::assertInstanceOf(BoundedRequest::class, $req1);
        self::assertTrue($req1->isWebhookRequest(), 'Subdirectory /shop/webhooks/paymos must match webhook predicate');
        $req1->body = $body1;
        $baseOb = ob_get_level();
        ob_start();
        try {
            $app->start();
        } finally {
            while (ob_get_level() > $baseOb) {
                ob_end_clean();
            }
        }
        self::assertSame(200, $app->response()->status());
        // [R2-M-03] Request::$allowMethodOverride MUST be restored immediately after webhook request!
        self::assertTrue(Request::$allowMethodOverride);

        // [R2-M-02] Subdirectory POST /shop/webhooks/paymos with X-HTTP-Method-Override: OPTIONS -> 405 + Allow: POST
        $appSubOpt = new Engine();
        $appSubOpt->set('flight.handle_errors', false);
        $mwSubOpt = new PaymosWebhookMiddleware(app: $appSubOpt, webhookSecret: $secret, clock: static fn(): int => 1700000000);
        PaymosFlightPlugin::mountWebhookRoute($appSubOpt, '/webhooks/paymos', $mwSubOpt, static function (): void {
            self::fail('Method-override on subdirectory webhook must not run handler');
        });
        $resSubOpt = $this->dispatchFlight(
            $appSubOpt,
            'POST',
            '/shop/webhooks/paymos',
            [
                'Content-Type'           => 'application/json',
                'X-HTTP-Method-Override' => 'OPTIONS',
                'X-Webhook-Signature'    => $sig1,
            ],
            $body1,
            [],
            [],
            '/shop/index.php'
        );
        self::assertSame(405, $resSubOpt['status']);
        self::assertSame('POST', array_change_key_case($resSubOpt['headers'], CASE_LOWER)['allow'] ?? null);
        self::assertTrue(Request::$allowMethodOverride);

        // [R2-H-04] & [R2-M-03] Run 2 on the SAME Engine: non-webhook route with X-HTTP-Method-Override: DELETE
        // MUST STILL use BoundedRequest (not overwritten by Flight's Request::class) AND honor method override!
        $_SERVER = [
            'REQUEST_METHOD'              => 'POST',
            'REQUEST_URI'                 => '/shop/items/42',
            'SCRIPT_NAME'                 => '/shop/index.php',
            'SERVER_NAME'                 => 'localhost',
            'HTTP_HOST'                   => 'localhost',
            'SERVER_PROTOCOL'             => 'HTTP/1.1',
            'HTTP_X_HTTP_METHOD_OVERRIDE' => 'DELETE',
        ];
        $_GET = [];
        $_POST = [];
        $_REQUEST = [];
        $baseOb2 = ob_get_level();
        ob_start();
        try {
            $app->start();
        } finally {
            while (ob_get_level() > $baseOb2) {
                ob_end_clean();
            }
        }
        self::assertSame(200, $app->response()->status());
        self::assertSame([BoundedRequest::class, BoundedRequest::class], $seenClasses);
        self::assertSame(['DELETE'], $seenMethods);
        self::assertInstanceOf(BoundedRequest::class, $app->request());
    }

    public function testSlashQuoteSecretScrubbingAcrossJsonHaltAndDebugError(): void
    {
        $secret = implode('_', ['whsec', 'slash/quote"test', '999999']);
        $body = $this->sampleWebhookBody('evt_slashquote_1', true);
        $sig = PaymosWebhookVerifier::buildSignatureHeader($secret, 1700000000, $body);

        // 1) [R2-H-05] $app->json() (JSON_UNESCAPED_SLASHES + default flags) scrubs secret containing '/' and '"'
        $appJson = $this->buildWebhookEngine($secret, null, 'sandbox', static function (array $event, Engine $app) use ($secret): void {
            $app->response()->status(200)->header('Content-Type', 'application/json');
            $app->response()->write(json_encode([
                'default'   => $secret,
                'unescaped' => $secret,
            ], JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES));
        });
        $resJson = $this->dispatchFlight(
            $appJson,
            'POST',
            '/webhooks/paymos',
            ['Content-Type' => 'application/json', 'X-Webhook-Signature' => $sig],
            $body
        );
        self::assertSame(200, $resJson['status']);
        self::assertStringNotContainsString('999999', $resJson['body']);
        self::assertStringNotContainsString('slash/quote', $resJson['body']);

        // 2) [R2-H-05] flight.debug = true + handler throws exception containing secret -> scrubbed in body AND echoed HTML!
        $store = new InMemoryReplayStore(100, static fn(): int => 1700000000);
        $appDebug = new Engine();
        $appDebug->set('flight.handle_errors', false);
        $appDebug->set('flight.debug', true);
        $mwDebug = new PaymosWebhookMiddleware(
            app: $appDebug,
            webhookSecret: $secret,
            expectedEnvironment: 'sandbox',
            replayStore: $store,
            clock: static fn(): int => 1700000000
        );
        PaymosFlightPlugin::mountWebhookRoute(
            $appDebug,
            '/webhooks/paymos',
            $mwDebug,
            static function (array $event, Engine $engine) use ($secret): void {
                $engine->response()->header('X-Debug-Err', "hdr {$secret}");
                throw new RuntimeException("Debug leak: {$secret}");
            }
        );

        // Dispatch via handleException path (Flight catches Throwable when flight.handle_errors = true via _error)
        $_SERVER = [
            'REQUEST_METHOD'           => 'POST',
            'REQUEST_URI'              => '/webhooks/paymos',
            'SCRIPT_NAME'              => '/index.php',
            'SERVER_NAME'              => 'localhost',
            'HTTP_HOST'                => 'localhost',
            'SERVER_PROTOCOL'          => 'HTTP/1.1',
            'CONTENT_TYPE'             => 'application/json',
            'HTTP_X_WEBHOOK_SIGNATURE' => $sig,
        ];
        $_GET = [];
        $_POST = [];
        $_REQUEST = [];
        $appDebug->clear('paymos._cached_bounded_request');
        $appDebug->request()->body = $body;

        $baseOb = ob_get_level();
        ob_start();
        $echoed = '';
        try {
            try {
                $appDebug->start();
            } catch (RuntimeException $e) {
                $appDebug->error($e);
            }
        } finally {
            while (ob_get_level() > $baseOb) {
                $chunk = ob_get_clean();
                if (is_string($chunk)) {
                    $echoed = $chunk . $echoed;
                }
            }
        }
        $combined = $echoed . "\n" . $appDebug->response()->getBody() . "\n" . json_encode($appDebug->response()->headers(), JSON_THROW_ON_ERROR);
        self::assertSame(500, $appDebug->response()->status());
        self::assertStringNotContainsString('999999', $combined, 'Debug error leaked secret suffix');
        self::assertStringNotContainsString('slash/quote', $combined, 'Debug error leaked secret prefix');
        self::assertStringNotContainsString('&quot;test', $combined, 'Debug error leaked HTML-escaped secret');
        self::assertStringContainsString('[REDACTED]', $combined);
        // Replay lease MUST have been rolled back on _error() too
        self::assertTrue($store->acquire('test:evt_slashquote_1', 60, 'after_debug_error_tok1'));
    }

    public function testLiveHttpNonWebhookLargeJsonPreservedWhileWebhookReturns413(): void
    {
        if (!extension_loaded('curl')) {
            self::markTestSkipped('ext-curl required for live php -S test.');
        }

        $sock = stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr);
        if ($sock === false) {
            self::fail("Unable to allocate loopback port: {$errstr}");
        }
        $name = stream_socket_get_name($sock, false);
        fclose($sock);
        self::assertIsString($name);
        [, $port] = explode(':', $name, 2);

        $secret = implode('_', ['whsec', 'slash/quote"test', 'liveserver99']);
        $router = __DIR__ . '/fixtures/flight_live_app.php';
        $cmd = [PHP_BINARY, '-S', "127.0.0.1:{$port}", $router];
        $cleanEnv = [];
        foreach (array_merge($_ENV, $_SERVER, [
            'PAYMOS_LIVE_WEBHOOK_SECRET' => $secret,
            'PAYMOS_LIVE_DEBUG'          => '1',
        ]) as $k => $v) {
            if (is_string($k) && is_string($v)) {
                $cleanEnv[$k] = $v;
            }
        }
        $proc = proc_open($cmd, [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, null, $cleanEnv);
        self::assertIsResource($proc);

        try {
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
            self::assertTrue($ready, 'Live Flight server did not start in time.');

            $padLen = 1_200_000; // > 1 MiB
            $bigJson = '{"pad":"' . str_repeat('B', $padLen) . '"}';

            // 1) [R2-M-01] Non-webhook POST /api/upload with 1.2 MiB JSON preserves full body AND $req->data!
            $ch1 = curl_init("http://127.0.0.1:{$port}/api/upload");
            self::assertNotFalse($ch1);
            curl_setopt_array($ch1, [
                CURLOPT_POST           => true,
                CURLOPT_POSTFIELDS     => $bigJson,
                CURLOPT_HTTPHEADER     => ['Content-Type: application/json'],
                CURLOPT_RETURNTRANSFER => true,
                CURLOPT_TIMEOUT        => 5,
            ]);
            $res1 = curl_exec($ch1);
            $code1 = (int) curl_getinfo($ch1, CURLINFO_RESPONSE_CODE);
            curl_close($ch1);
            self::assertSame(200, $code1);
            self::assertIsString($res1);
            $decoded1 = json_decode($res1, true, 16, JSON_THROW_ON_ERROR);
            self::assertSame(strlen($bigJson), $decoded1['body_len']);
            self::assertSame($padLen, $decoded1['pad_len']);
            self::assertSame(BoundedRequest::class, $decoded1['request_class']);
            self::assertFalse($decoded1['is_webhook_req']);

            // 2) [C-04] & [R2-M-01] Webhook POST /webhooks/paymos with 1.2 MiB JSON returns strict RFC 9457 413!
            $ch2 = curl_init("http://127.0.0.1:{$port}/webhooks/paymos");
            self::assertNotFalse($ch2);
            curl_setopt_array($ch2, [
                CURLOPT_POST           => true,
                CURLOPT_POSTFIELDS     => $bigJson,
                CURLOPT_HTTPHEADER     => [
                    'Content-Type: application/json',
                    'X-Webhook-Signature: t=1700000000,v1=' . str_repeat('a', 64),
                ],
                CURLOPT_RETURNTRANSFER => true,
                CURLOPT_TIMEOUT        => 5,
            ]);
            $res2 = curl_exec($ch2);
            $code2 = (int) curl_getinfo($ch2, CURLINFO_RESPONSE_CODE);
            curl_close($ch2);
            self::assertSame(413, $code2);
            self::assertIsString($res2);
            $decoded2 = json_decode($res2, true, 16, JSON_THROW_ON_ERROR);
            self::assertSame(413, $decoded2['status']);

            // 3) [R3-M-01] Live HTTP/1.1 flight.debug = true exception scrubbing:
            //    curl_errno === 0 (NO CURLE_PARTIAL_FILE!), HTTP 500, Content-Length === strlen($body), ZERO secret leak!
            $debugBody = $this->sampleWebhookBody('evt_live_debug_1', true);
            $debugSig = PaymosWebhookVerifier::buildSignatureHeader($secret, 1700000000, $debugBody);
            $debugRespHeaders = [];
            $ch3 = curl_init("http://127.0.0.1:{$port}/webhooks/debug-boom");
            self::assertNotFalse($ch3);
            curl_setopt_array($ch3, [
                CURLOPT_POST           => true,
                CURLOPT_POSTFIELDS     => $debugBody,
                CURLOPT_HTTPHEADER     => [
                    'Content-Type: application/json',
                    'X-Webhook-Signature: ' . $debugSig,
                ],
                CURLOPT_RETURNTRANSFER => true,
                CURLOPT_TIMEOUT        => 5,
                CURLOPT_HEADERFUNCTION => static function ($ch, string $line) use (&$debugRespHeaders): int {
                    $colon = strpos($line, ':');
                    if ($colon !== false) {
                        $hName = strtolower(trim(substr($line, 0, $colon)));
                        $hVal = trim(substr($line, $colon + 1));
                        $debugRespHeaders[$hName] = $hVal;
                    }

                    return strlen($line);
                },
            ]);
            $res3 = curl_exec($ch3);
            $errno3 = curl_errno($ch3);
            $err3 = curl_error($ch3);
            $code3 = (int) curl_getinfo($ch3, CURLINFO_RESPONSE_CODE);
            curl_close($ch3);

            self::assertSame(0, $errno3, "Expected curl_errno=0 (no CURLE_PARTIAL_FILE), got {$errno3}: {$err3}");
            self::assertSame(500, $code3);
            self::assertIsString($res3);
            self::assertNotSame('', $res3);
            self::assertArrayHasKey('content-length', $debugRespHeaders);
            self::assertSame((string) strlen($res3), $debugRespHeaders['content-length']);
            self::assertStringNotContainsString('liveserver99', $res3);
            self::assertStringNotContainsString('slash/quote', $res3);
            self::assertStringNotContainsString('&quot;test', $res3);
            self::assertStringNotContainsString('liveserver99', json_encode($debugRespHeaders, JSON_THROW_ON_ERROR));
            self::assertStringContainsString('[REDACTED]', $res3);
        } finally {
            proc_terminate($proc);
            proc_close($proc);
        }
    }
}
