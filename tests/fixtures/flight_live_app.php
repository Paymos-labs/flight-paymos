<?php

declare(strict_types=1);

// Minimal real FlightPHP v3 app served via `php -S` for live php://input integration tests
// proving non-webhook > 1 MiB JSON preservation alongside webhook <= 1 MiB bounded 413 enforcement.

// Standard front-controller SCRIPT_NAME under PHP built-in CLI server (`php -S`)
$_SERVER['SCRIPT_NAME'] = '/index.php';

require dirname(__DIR__, 2) . '/vendor/autoload.php';

use flight\Engine;
use Paymos\Flight\PaymosConfig;
use Paymos\Flight\PaymosFlightPlugin;
use Paymos\Flight\PaymosWebhookMiddleware;

$secret = getenv('PAYMOS_LIVE_WEBHOOK_SECRET') ?: implode('_', ['whsec', 'test', 'live_fallback']);

$app = new Engine();
if (getenv('PAYMOS_LIVE_DEBUG') === '1') {
    $app->set('flight.debug', true);
}
$config = new PaymosConfig(webhookSecret: $secret);
PaymosFlightPlugin::register($app, $config);

$mw = PaymosWebhookMiddleware::fromConfig($app, $config, null, static fn(): int => 1700000000);
PaymosFlightPlugin::mountWebhookRoute(
    $app,
    '/webhooks/paymos',
    $mw,
    static function (array $event, Engine $engine): void {
        $engine->json(['received' => true, 'event_id' => $event['event_id']], 200);
    }
);

PaymosFlightPlugin::mountWebhookRoute(
    $app,
    '/webhooks/debug-boom',
    $mw,
    static function (array $event, Engine $engine) use ($secret): void {
        $engine->response()->header('X-Debug-Leak', "hdr {$secret}");
        throw new RuntimeException("Live debug leak: {$secret}");
    }
);

$app->route('POST /api/upload', static function () use ($app): void {
    $req = $app->request();
    $pad = $req->data->pad;
    $app->json([
        'body_len'       => strlen($req->getBody()),
        'pad_len'        => is_string($pad) ? strlen($pad) : -1,
        'request_class'  => get_class($req),
        'is_webhook_req' => method_exists($req, 'isWebhookRequest') ? $req->isWebhookRequest() : null,
    ], 200);
});

$app->start();
