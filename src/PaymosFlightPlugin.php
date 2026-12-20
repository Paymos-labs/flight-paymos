<?php

declare(strict_types=1);

namespace Paymos\Flight;

use flight\Engine;
use flight\net\Request;
use flight\net\Route;
use flight\net\Router;
use InvalidArgumentException;
use Paymos\Flight\Http\BoundedRequest;
use Paymos\Flight\Http\PaymosTransportInterface;
use Paymos\Flight\Replay\PaymosReplayStoreInterface;
use ReflectionProperty;
use Throwable;
use WeakMap;

/**
 * FlightPHP v3 registration and routing helper for Paymos Merchant API v1 & Webhooks.
 *
 * Registers:
 * - BoundedRequest (preventing unbounded php://input buffering & eager json_decode on webhook routes)
 * - $app->paymos() / $app->paymosClient(): PaymosClient
 * - $app->paymosVerifyWebhook(?string $rawBody, ?string $signatureHeader, ?int $nowSeconds): array
 * - $app->paymosProblem(PaymosProblemDetails|int $problemOrStatus, ...): PaymosProblemDetails
 *
 * And mounts fail-closed POST webhook routes with automatic replay rollback on exception, halt(5xx), or 5xx:
 *   PaymosFlightPlugin::mountWebhookRoute($app, '/webhooks/paymos', $middleware, $handler);
 */
final class PaymosFlightPlugin
{
    private const HALT_BRIDGE_VAR = 'paymos._halt_bridge_installed';
    private const CONFIG_VAR = 'paymos.config';
    private const CACHED_REQUEST_VAR = 'paymos._cached_bounded_request';
    private const MAX_BODY_BYTES_VAR = 'paymos._max_webhook_body_bytes';
    private const START_DISPATCHED_VAR = 'paymos._start_dispatched';
    private const PREV_METHOD_OVERRIDE_VAR = 'paymos._prev_allow_method_override';
    private const ERROR_SCRUB_MW_VAR = 'paymos._error_scrub_middleware';
    private const ERROR_OB_LEVEL_VAR = 'paymos._error_ob_level';

    /** @var WeakMap<Route, bool>|null */
    private static ?WeakMap $wrappedRoutes = null;

    /**
     * Register Paymos services and helpers onto a FlightPHP v3 Engine instance.
     *
     * @param (callable(): int)|null      $clock
     * @param (callable(int): void)|null  $sleeper
     */
    public static function register(
        Engine $app,
        PaymosConfig $config,
        ?PaymosTransportInterface $transport = null,
        ?PaymosReplayStoreInterface $replayStore = null,
        ?callable $clock = null,
        ?callable $sleeper = null
    ): void {
        self::ensureHaltBridge($app);

        $app->set(self::CONFIG_VAR, $config);
        if ($replayStore !== null) {
            $app->set('paymos.replay_store', $replayStore);
        }

        $app->register('paymos', PaymosClient::class, [$config, $transport, $clock, $sleeper]);

        $app->map('paymosClient', static function () use ($app): PaymosClient {
            /** @var PaymosClient $client */
            $client = $app->paymos();

            return $client;
        });

        $app->map('paymosVerifyWebhook', static function (
            ?string $rawBody = null,
            ?string $signatureHeader = null,
            ?int $nowSeconds = null
        ) use ($app, $config, $clock): array {
            if ($rawBody === null && $signatureHeader === null) {
                if ($app->has(PaymosWebhookMiddleware::EVENT_VAR_KEY)) {
                    $existing = $app->get(PaymosWebhookMiddleware::EVENT_VAR_KEY);
                    if (is_array($existing)) {
                        return $existing;
                    }
                }

                // Full HTTP framing + bounded body read (<= 1 MiB + 1) when invoked without explicit raw args
                $request = $app->request();
                $method = isset($_SERVER['REQUEST_METHOD']) && is_string($_SERVER['REQUEST_METHOD']) && $_SERVER['REQUEST_METHOD'] !== ''
                    ? $_SERVER['REQUEST_METHOD']
                    : $request->method;
                $headers = PaymosWebhookMiddleware::extractServerHeaders($app);
                $rawQueryString = isset($_SERVER['QUERY_STRING']) && is_string($_SERVER['QUERY_STRING']) && $_SERVER['QUERY_STRING'] !== ''
                    ? $_SERVER['QUERY_STRING']
                    : (is_string(parse_url($request->url, PHP_URL_QUERY)) ? (string) parse_url($request->url, PHP_URL_QUERY) : null);
                $queryParams = $request->query->getData();

                if (
                    strtoupper(trim($request->method)) !== 'POST'
                    || PaymosWebhookVerifier::containsMethodOverrideInParams($_POST)
                ) {
                    throw new WebhookVerificationException(
                        PaymosWebhookVerifier::problemForFailure(405),
                        'method_override_forbidden'
                    );
                }

                PaymosWebhookVerifier::validateHttpRequestPreBody(
                    $method,
                    $headers,
                    $queryParams,
                    $rawQueryString,
                    PaymosCatalog::MAX_WEBHOOK_BODY_BYTES
                );

                $boundedBody = PaymosWebhookMiddleware::readBoundedBodyFromRequest(
                    $request,
                    PaymosCatalog::MAX_WEBHOOK_BODY_BYTES
                );
                $resolvedNow = $nowSeconds ?? ($clock !== null ? $clock() : null);

                $verified = PaymosWebhookVerifier::verifyHttpRequest(
                    $method,
                    $headers,
                    $boundedBody,
                    $config->webhookSecret,
                    $config->previousWebhookSecret,
                    $config->webhookToleranceSeconds,
                    $resolvedNow,
                    $queryParams,
                    $config->requireKnownWebhookEventType,
                    PaymosCatalog::MAX_WEBHOOK_BODY_BYTES,
                    $rawQueryString,
                    $config->expectedWebhookEnvironment,
                    true
                );

                return $verified['event'];
            }

            $resolvedBody = $rawBody ?? PaymosWebhookMiddleware::readBoundedBodyFromRequest(
                $app->request(),
                PaymosCatalog::MAX_WEBHOOK_BODY_BYTES
            );
            $resolvedSig = $signatureHeader;
            if ($resolvedSig === null) {
                $hdr = $app->request()->getHeader(PaymosCatalog::WEBHOOK_SIGNATURE_HEADER);
                $resolvedSig = $hdr !== '' ? $hdr : null;
            }
            $resolvedNow = $nowSeconds ?? ($clock !== null ? $clock() : null);

            return PaymosWebhookVerifier::verifyAndDecode(
                $resolvedBody,
                $resolvedSig,
                $config->webhookSecret,
                $config->previousWebhookSecret,
                $config->webhookToleranceSeconds,
                $resolvedNow,
                $config->requireKnownWebhookEventType,
                PaymosCatalog::MAX_WEBHOOK_BODY_BYTES,
                $config->expectedWebhookEnvironment
            );
        });

        $app->map('paymosProblem', static function (
            PaymosProblemDetails|int $problemOrStatus,
            ?string $code = null,
            ?string $detail = null,
            ?string $title = null,
            array $extraHeaders = []
        ) use ($app, $config): PaymosProblemDetails {
            $secrets = $config->collectActiveSecrets();
            if ($problemOrStatus instanceof PaymosProblemDetails) {
                return self::applyProblemToResponse($app, $problemOrStatus, $secrets);
            }

            $resolvedCode = $code ?? PaymosProblemDetails::defaultCodeForStatus($problemOrStatus);
            $resolvedDetail = $detail ?? PaymosCatalog::defaultStatusTitle($problemOrStatus);
            $problem = new PaymosProblemDetails(
                $problemOrStatus,
                $resolvedCode,
                $resolvedDetail,
                $title,
                null,
                null,
                [],
                $extraHeaders,
                null,
                null,
                $secrets
            );

            return self::applyProblemToResponse($app, $problem, $secrets);
        });
    }

    /**
     * Mount a strict POST Paymos webhook route with PaymosWebhookMiddleware (stripping Flight's automatic
     * OPTIONS method) and automatic replay rollback whenever $handler throws an exception or emits >= 500
     * (preserving the replay lease if a 2xx response was already committed).
     *
     * @throws InvalidArgumentException
     */
    public static function mountWebhookRoute(
        Engine $app,
        string $path,
        PaymosWebhookMiddleware $middleware,
        callable $handler
    ): Route {
        if ($middleware->getEngine() !== $app) {
            throw new InvalidArgumentException(
                'PaymosWebhookMiddleware was constructed for a different flight\\Engine instance.'
            );
        }
        if ($path === '' || $path[0] !== '/' || PaymosRedactor::containsWhitespaceOrControl($path)) {
            throw new InvalidArgumentException('Webhook route path must start with "/" and contain no whitespace or controls.');
        }

        self::ensureHaltBridge($app, $middleware->getMaxBodyBytes());

        $route = $app->route('POST ' . $path, static function (mixed ...$routeParams) use ($app, $middleware, $handler): mixed {
            $event = $app->get(PaymosWebhookMiddleware::EVENT_VAR_KEY);
            try {
                $result = $handler($event, $app, ...$routeParams);
            } catch (Throwable $e) {
                if (!$app->response()->sent() || $app->response()->status() >= 500) {
                    $middleware->rollbackReplay();
                }
                self::restoreMethodOverride($app);

                throw $e;
            }

            if ($app->response()->status() >= 500) {
                $middleware->rollbackReplay();
            }

            return $result;
        })->addMiddleware($middleware);

        // Strip Flight Router::map()'s automatic 'OPTIONS' method + index entry so OPTIONS returns RFC 9457 405 + Allow: POST
        self::stripOptionsFromWebhookRoute($app->router(), $route);

        if (self::$wrappedRoutes === null) {
            self::$wrappedRoutes = new WeakMap();
        }
        self::$wrappedRoutes[$route] = true;

        return $route;
    }

    /**
     * Apply a scrubbed RFC 9457 PaymosProblemDetails envelope onto Flight's current Response.
     *
     * @param list<string> $explicitSecrets
     */
    public static function applyProblemToResponse(
        Engine $app,
        PaymosProblemDetails $problem,
        array $explicitSecrets = []
    ): PaymosProblemDetails {
        $config = $app->get(self::CONFIG_VAR);
        if ($config instanceof PaymosConfig) {
            $explicitSecrets = array_values(array_unique(array_merge($explicitSecrets, $config->collectActiveSecrets())));
        }

        $rawHeaders = $problem->getHeaders();
        $extraHeaders = [];
        foreach ($rawHeaders as $hName => $hVal) {
            $lower = strtolower($hName);
            if ($lower === 'content-type' || $lower === 'x-content-type-options' || $lower === 'cache-control') {
                continue;
            }
            $extraHeaders[$hName] = $hVal;
        }

        $scrubbed = new PaymosProblemDetails(
            $problem->getStatus(),
            $problem->getCode(),
            $problem->getDetail(),
            $problem->getTitle(),
            $problem->getType(),
            $problem->getField(),
            $problem->getFieldErrors(),
            $extraHeaders,
            $problem->getInstance(),
            $problem->getTraceId(),
            $explicitSecrets
        );

        $response = $app->response();
        $response->clearBody();
        $response->status($scrubbed->getStatus());
        foreach ($scrubbed->getHeaders() as $headerName => $headerValue) {
            $response->header($headerName, $headerValue);
        }
        $response->write($scrubbed->toJson(), true);

        return $scrubbed;
    }

    /**
     * Install idempotent FlightPHP v3 hooks guaranteeing:
     * 1. BoundedRequest replaces unbounded php://input buffering and eager json_decode on webhook routes.
     * 2. 'OPTIONS' is stripped from every PaymosWebhookMiddleware route and method-override rewriting is disabled
     *    before Router::route() runs so OPTIONS and X-HTTP-Method-Override: OPTIONS emit RFC 9457 405 + Allow: POST.
     * 3. Option B (->addMiddleware()) route callbacks roll back replay on uncaught exceptions (preserving 2xx leases).
     * 4. halt() translates middleware rejections to exact RFC 9457 responses, rolls back replay on halt(5xx),
     *    and scrubs active secrets from halt() bodies.
     * 5. error() rolls back replay on uncaught exceptions (preserving committed 2xx leases).
     * 6. Request-scoped webhook vars are cleared after start() completes.
     */
    public static function ensureHaltBridge(
        Engine $app,
        int $maxBodyBytes = PaymosCatalog::MAX_WEBHOOK_BODY_BYTES
    ): void {
        $existingMax = $app->get(self::MAX_BODY_BYTES_VAR);
        if (!is_int($existingMax) || $maxBodyBytes < $existingMax) {
            $app->set(self::MAX_BODY_BYTES_VAR, $maxBodyBytes);
        }

        if ($app->get(self::HALT_BRIDGE_VAR) === true) {
            return;
        }
        $app->set(self::HALT_BRIDGE_VAR, true);

        // Map 'request' via Dispatcher (takes precedence over Loader::register('request', Request::class)
        // on 2nd+ $app->start() calls in persistent workers / multi-dispatch tests!)
        $deferPredicate = static fn(string $url): bool => self::isWebhookRequestUrl($app, $url);
        $app->map('request', static function () use ($app, $deferPredicate): BoundedRequest {
            $cached = $app->get(self::CACHED_REQUEST_VAR);
            if ($cached instanceof BoundedRequest) {
                return $cached;
            }
            $limit = $app->get(self::MAX_BODY_BYTES_VAR);
            $effectiveLimit = is_int($limit) && $limit >= 1 ? $limit : PaymosCatalog::MAX_WEBHOOK_BODY_BYTES;
            $req = new BoundedRequest([], $effectiveLimit, $deferPredicate);
            $app->set(self::CACHED_REQUEST_VAR, $req);

            return $req;
        });

        $app->before('start', static function () use ($app): void {
            if (self::$wrappedRoutes === null) {
                self::$wrappedRoutes = new WeakMap();
            }

            // On 2nd+ $app->start() calls, drop any stale cached BoundedRequest so fresh $_SERVER is read
            if ($app->get(self::START_DISPATCHED_VAR) === true) {
                $app->clear(self::CACHED_REQUEST_VAR);
            }
            $app->set(self::START_DISPATCHED_VAR, true);

            $caseSensitive = (bool) $app->get('flight.case_sensitive');
            $rawUri = isset($_SERVER['REQUEST_URI']) && is_string($_SERVER['REQUEST_URI']) && $_SERVER['REQUEST_URI'] !== ''
                ? $_SERVER['REQUEST_URI']
                : '/';
            $normalizedUri = BoundedRequest::normalizeUrlForRouting($rawUri);

            $matchedWebhookRoute = false;
            foreach ($app->router()->getRoutes() as $route) {
                $mw = self::findPaymosMiddlewareOnRoute($route);
                if ($mw === null) {
                    continue;
                }

                // Strip 'OPTIONS' added automatically by Router::map() (both $route->methods and Router::$routesByMethod)
                self::stripOptionsFromWebhookRoute($app->router(), $route);

                // Guard Option B (->addMiddleware()) callbacks against uncaught exceptions
                if (!isset(self::$wrappedRoutes[$route]) && is_callable($route->callback)) {
                    $origCallback = $route->callback;
                    $route->callback = static function (mixed ...$args) use ($app, $mw, $origCallback): mixed {
                        try {
                            return $origCallback(...$args);
                        } catch (Throwable $e) {
                            if (!$app->response()->sent() || $app->response()->status() >= 500) {
                                $mw->rollbackReplay();
                            }
                            self::restoreMethodOverride($app);

                            throw $e;
                        }
                    };
                    self::$wrappedRoutes[$route] = true;
                }

                if ($route->matchUrl($normalizedUri, $caseSensitive)) {
                    $matchedWebhookRoute = true;
                }
            }

            if ($matchedWebhookRoute) {
                // Capture prior setting and prevent Flight Request::getMethod() from rewriting X-HTTP-Method-Override
                if (!$app->has(self::PREV_METHOD_OVERRIDE_VAR)) {
                    $app->set(self::PREV_METHOD_OVERRIDE_VAR, Request::$allowMethodOverride);
                }
                Request::$allowMethodOverride = false;
                $rawMethod = isset($_SERVER['REQUEST_METHOD']) && is_string($_SERVER['REQUEST_METHOD']) && $_SERVER['REQUEST_METHOD'] !== ''
                    ? strtoupper($_SERVER['REQUEST_METHOD'])
                    : null;
                if ($rawMethod !== null) {
                    $req = $app->request();
                    $req->method = $rawMethod;
                }
            }
        });

        $app->after('start', static function () use ($app): void {
            self::restoreMethodOverride($app);
            $app->clear(self::CACHED_REQUEST_VAR);
            $app->clear(PaymosWebhookMiddleware::EVENT_VAR_KEY);
            $app->clear(PaymosWebhookMiddleware::VERIFICATION_VAR_KEY);
            $app->clear(PaymosWebhookMiddleware::PROBLEM_VAR_KEY);
            $app->clear(PaymosWebhookMiddleware::REPLAY_KEY_VAR_KEY);
            $app->clear(PaymosWebhookMiddleware::REPLAY_TOKEN_VAR_KEY);
            $app->clear(PaymosWebhookMiddleware::ACTIVE_MIDDLEWARE_VAR_KEY);
        });

        $app->before('methodNotFound', static function (array &$params) use ($app): void {
            $route = $params[0] ?? null;
            if (!$route instanceof Route) {
                return;
            }
            if (self::findPaymosMiddlewareOnRoute($route) !== null) {
                $problem = PaymosWebhookVerifier::problemForFailure(405);
                $scrubbed = self::applyProblemToResponse($app, $problem);
                $app->set(PaymosWebhookMiddleware::PROBLEM_VAR_KEY, $scrubbed);
            }
        });

        $app->before('error', static function () use ($app): void {
            self::restoreMethodOverride($app);
            $activeMw = $app->get(PaymosWebhookMiddleware::ACTIVE_MIDDLEWARE_VAR_KEY);
            if ($activeMw instanceof PaymosWebhookMiddleware) {
                $app->clear(PaymosWebhookMiddleware::ACTIVE_MIDDLEWARE_VAR_KEY);
                if (!$app->response()->sent() || $app->response()->status() >= 500) {
                    $activeMw->rollbackReplay();
                }
                $activeMw->scrubResponseHeaders($app->response());
                $app->response()->content_length = false;
                $app->set(self::ERROR_SCRUB_MW_VAR, $activeMw);
                ob_start();
                $app->set(self::ERROR_OB_LEVEL_VAR, ob_get_level());
            }
        });

        $app->after('error', static function () use ($app): void {
            $scrubMw = $app->get(self::ERROR_SCRUB_MW_VAR);
            $obLevel = $app->get(self::ERROR_OB_LEVEL_VAR);
            $app->clear(self::ERROR_SCRUB_MW_VAR);
            $app->clear(self::ERROR_OB_LEVEL_VAR);

            if ($scrubMw instanceof PaymosWebhookMiddleware) {
                $response = $app->response();
                $scrubMw->scrubResponseHeaders($response);
                $body = $response->getBody();
                if ($body !== '') {
                    $scrubbedBody = $scrubMw->scrubResponseText($body);
                    if ($scrubbedBody !== $body) {
                        $response->write($scrubbedBody, true);
                    }
                }
                if (is_int($obLevel) && ob_get_level() >= $obLevel) {
                    $captured = ob_get_clean();
                    if (is_string($captured) && $captured !== '') {
                        $scrubbedCaptured = $scrubMw->scrubResponseText($captured);
                        $response->header('Content-Length', (string) strlen($scrubbedCaptured));
                        if (!headers_sent()) {
                            header_remove('Content-Length');
                            header('Content-Length: ' . strlen($scrubbedCaptured), true);
                        }
                        echo $scrubbedCaptured;
                    }
                }
            }
        });

        $app->before('halt', static function (array &$params) use ($app): void {
            self::restoreMethodOverride($app);

            $problem = $app->get(PaymosWebhookMiddleware::PROBLEM_VAR_KEY);
            if ($problem instanceof PaymosProblemDetails) {
                $app->clear(PaymosWebhookMiddleware::PROBLEM_VAR_KEY);

                $response = $app->response();
                $response->clearBody();
                $response->status($problem->getStatus());
                foreach ($problem->getHeaders() as $headerName => $headerValue) {
                    $response->header($headerName, $headerValue);
                }

                $params[0] = $problem->getStatus();
                $params[1] = $problem->toJson();

                return;
            }

            $activeMw = $app->get(PaymosWebhookMiddleware::ACTIVE_MIDDLEWARE_VAR_KEY);
            if ($activeMw instanceof PaymosWebhookMiddleware) {
                $haltCode = isset($params[0]) && is_int($params[0])
                    ? $params[0]
                    : (int) $app->response()->status();
                if ($haltCode >= 500) {
                    $activeMw->rollbackReplay();
                }
                $activeMw->scrubResponseHeaders($app->response());
                if (isset($params[1]) && is_string($params[1]) && $params[1] !== '') {
                    $params[1] = $activeMw->scrubResponseText($params[1]);
                }
            }
        });
    }

    private static function restoreMethodOverride(Engine $app): void
    {
        if ($app->has(self::PREV_METHOD_OVERRIDE_VAR)) {
            $prev = $app->get(self::PREV_METHOD_OVERRIDE_VAR);
            $app->clear(self::PREV_METHOD_OVERRIDE_VAR);
            if (is_bool($prev)) {
                Request::$allowMethodOverride = $prev;
            }
        }
    }

    private static function stripOptionsFromWebhookRoute(Router $router, Route $route): void
    {
        $route->methods = ['POST'];
        try {
            $prop = new ReflectionProperty(Router::class, 'routesByMethod');
            $byMethod = $prop->getValue($router);
            if (!is_array($byMethod)) {
                return;
            }
            $changed = false;
            foreach ($byMethod as $methodKey => $bucket) {
                if ($methodKey === 'POST' || !is_array($bucket)) {
                    continue;
                }
                foreach ($bucket as $idx => $candidate) {
                    if ($candidate === $route) {
                        unset($byMethod[$methodKey][$idx]);
                        $changed = true;
                    }
                }
            }
            if ($changed) {
                $prop->setValue($router, $byMethod);
            }
        } catch (Throwable) {
            // Best-effort index cleanup for future Flight internals changes
        }
    }

    private static function findPaymosMiddlewareOnRoute(Route $route): ?PaymosWebhookMiddleware
    {
        foreach ($route->middleware as $mw) {
            if ($mw instanceof PaymosWebhookMiddleware) {
                return $mw;
            }
        }

        return null;
    }

    private static function isWebhookRequestUrl(Engine $app, string $url): bool
    {
        $normalized = BoundedRequest::normalizeUrlForRouting($url);
        $caseSensitive = (bool) $app->get('flight.case_sensitive');
        foreach ($app->router()->getRoutes() as $route) {
            if (self::findPaymosMiddlewareOnRoute($route) !== null && $route->matchUrl($normalized, $caseSensitive)) {
                return true;
            }
        }

        return false;
    }
}
