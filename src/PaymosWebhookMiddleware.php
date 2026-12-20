<?php

declare(strict_types=1);

namespace Paymos\Flight;

use flight\Engine;
use flight\net\Response;
use InvalidArgumentException;
use Paymos\Flight\Http\BoundedRequest;
use Paymos\Flight\Replay\PaymosReplayStoreInterface;
use ReflectionProperty;

/**
 * Native FlightPHP v3 route middleware for fail-closed Paymos webhook verification.
 *
 * Attach directly to any Flight v3 route:
 *   $app->route('POST /webhooks/paymos', $handler)->addMiddleware($middleware);
 *
 * Or via PaymosFlightPlugin::mountWebhookRoute($app, '/webhooks/paymos', $middleware, $handler).
 *
 * Enforces in strict order:
 * 1. HTTP POST only + rejects X-HTTP-Method-Override / X-Method-Override / X-HTTP-Method / _method -> 405 + Allow: POST
 * 2. Bounded raw body <= 1 MiB (413 checked strictly BEFORE 415)
 * 3. Content-Type: application/json (optional charset=utf-8) & identity Content-Encoding -> 415
 * 4. Forbidden signature aliases & duplicate X-Webhook-Signature headers -> 400
 * 5. Constant-time dual-secret HMAC-SHA256 verification + 0..86400s replay window -> 401 + WWW-Authenticate
 * 6. Strict RFC 8259 envelope, monetary string fields, numeric fee percents, paid_late invariants,
 *    checkout URL allowlist, and optional live/sandbox environment pinning -> 400
 * 7. Optional atomic lease-token replay protection keyed by "<live|test>:<event_id>" -> 409 Conflict
 *    (with automatic rollback on handler exception, halt(5xx), or 5xx status while preserving 2xx leases)
 */
final class PaymosWebhookMiddleware
{
    public const EVENT_VAR_KEY = 'paymos.webhook_event';
    public const VERIFICATION_VAR_KEY = 'paymos.webhook_verification';
    public const PROBLEM_VAR_KEY = 'paymos.webhook_problem';
    public const REPLAY_KEY_VAR_KEY = 'paymos.webhook_replay_key';
    public const REPLAY_TOKEN_VAR_KEY = 'paymos.webhook_replay_token';
    public const ACTIVE_MIDDLEWARE_VAR_KEY = 'paymos._active_webhook_middleware';

    private const PAYMOS_CREDENTIAL_SCRUB_RE = '/(?<![A-Za-z0-9])(?:(?:pk|rk|sk|rs)_(?:live|test)_|whsec_)[^\s,"\'\}\];\\\\<>]+/i';
    private const PAYMOS_AUTH_SCRUB_RE = '/\bAuthorization\s*:\s*HMAC-SHA256\s+[^\s,"\'\}\];\\\\<>]+/i';
    private const MASKED_PK_RE = '/\Apk_(?:live|test)_\*{4}[A-Za-z0-9_-]{0,4}[).]*\z/';
    private const BINARY_CONTENT_TYPE_RE = '/\A(?:image\/|audio\/|video\/|font\/|application\/(?:octet-stream|pdf|zip|gzip|x-tar|wasm))/i';

    private Engine $app;

    /** @var string|list<string>|null */
    private string|array|null $webhookSecret;

    private ?string $previousWebhookSecret;
    private int $toleranceSeconds;
    private ?string $expectedEnvironment;
    private ?PaymosReplayStoreInterface $replayStore;
    private int $replayTtlSeconds;
    private bool $requireKnownEventType;
    private int $maxBodyBytes;

    /** @var (callable(): int)|null */
    private $clock;

    /** @var (callable(): string)|null */
    private $rawBodyResolver;

    /** @var (callable(): array<int|string, mixed>)|null */
    private $headersResolver;

    /** @var (callable(): string)|null */
    private $methodResolver;

    /**
     * @param string|list<string>|null                    $webhookSecret
     * @param (callable(): int)|null                      $clock
     * @param (callable(): string)|null                   $rawBodyResolver
     * @param (callable(): array<int|string, mixed>)|null $headersResolver
     * @param (callable(): string)|null                   $methodResolver
     * @throws InvalidArgumentException
     */
    public function __construct(
        Engine $app,
        string|array|null $webhookSecret,
        ?string $previousWebhookSecret = null,
        int $toleranceSeconds = PaymosCatalog::DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
        ?string $expectedEnvironment = null,
        ?PaymosReplayStoreInterface $replayStore = null,
        int $replayTtlSeconds = 86400,
        bool $requireKnownEventType = false,
        int $maxBodyBytes = PaymosCatalog::MAX_WEBHOOK_BODY_BYTES,
        ?callable $clock = null,
        ?callable $rawBodyResolver = null,
        ?callable $headersResolver = null,
        ?callable $methodResolver = null
    ) {
        if (
            $toleranceSeconds < PaymosCatalog::MIN_WEBHOOK_TOLERANCE_SECONDS
            || $toleranceSeconds > PaymosCatalog::MAX_WEBHOOK_TOLERANCE_SECONDS
        ) {
            throw new InvalidArgumentException(
                'toleranceSeconds must be between '
                . PaymosCatalog::MIN_WEBHOOK_TOLERANCE_SECONDS
                . ' and '
                . PaymosCatalog::MAX_WEBHOOK_TOLERANCE_SECONDS
                . '.'
            );
        }
        if (
            $expectedEnvironment !== null
            && $expectedEnvironment !== 'live'
            && $expectedEnvironment !== 'sandbox'
        ) {
            throw new InvalidArgumentException('expectedEnvironment must be "live", "sandbox", or null.');
        }
        if ($replayTtlSeconds < 1 || $replayTtlSeconds > 604800) {
            throw new InvalidArgumentException('replayTtlSeconds must be between 1 and 604800 seconds.');
        }
        if ($maxBodyBytes < 1 || $maxBodyBytes > PaymosCatalog::MAX_WEBHOOK_BODY_BYTES) {
            throw new InvalidArgumentException(
                'maxBodyBytes must be between 1 and ' . PaymosCatalog::MAX_WEBHOOK_BODY_BYTES . '.'
            );
        }

        $this->app = $app;
        $this->webhookSecret = $webhookSecret;
        $this->previousWebhookSecret = $previousWebhookSecret;
        $this->toleranceSeconds = $toleranceSeconds;
        $this->expectedEnvironment = $expectedEnvironment;
        $this->replayStore = $replayStore;
        $this->replayTtlSeconds = $replayTtlSeconds;
        $this->requireKnownEventType = $requireKnownEventType;
        $this->maxBodyBytes = $maxBodyBytes;
        $this->clock = $clock;
        $this->rawBodyResolver = $rawBodyResolver;
        $this->headersResolver = $headersResolver;
        $this->methodResolver = $methodResolver;

        PaymosFlightPlugin::ensureHaltBridge($app, $maxBodyBytes);
    }

    /**
     * Build a PaymosWebhookMiddleware directly from a PaymosConfig instance.
     *
     * @param (callable(): int)|null                      $clock
     * @param (callable(): string)|null                   $rawBodyResolver
     * @param (callable(): array<int|string, mixed>)|null $headersResolver
     * @param (callable(): string)|null                   $methodResolver
     */
    public static function fromConfig(
        Engine $app,
        PaymosConfig $config,
        ?PaymosReplayStoreInterface $replayStore = null,
        ?callable $clock = null,
        ?callable $rawBodyResolver = null,
        ?callable $headersResolver = null,
        ?callable $methodResolver = null
    ): self {
        return new self(
            $app,
            $config->webhookSecret,
            $config->previousWebhookSecret,
            $config->webhookToleranceSeconds,
            $config->expectedWebhookEnvironment,
            $replayStore,
            $config->webhookReplayTtlSeconds,
            $config->requireKnownWebhookEventType,
            PaymosCatalog::MAX_WEBHOOK_BODY_BYTES,
            $clock,
            $rawBodyResolver,
            $headersResolver,
            $methodResolver
        );
    }

    public function getEngine(): Engine
    {
        return $this->app;
    }

    public function getMaxBodyBytes(): int
    {
        return $this->maxBodyBytes;
    }

    /**
     * FlightPHP v3 before() middleware hook.
     *
     * Returns true on verified delivery (populating $app->get('paymos.webhook_event')),
     * or prepares a scrubbed RFC 9457 Problem Details response and returns false to halt the chain.
     *
     * @param array<int|string, mixed> $params
     */
    public function before(array $params): bool
    {
        PaymosFlightPlugin::ensureHaltBridge($this->app, $this->maxBodyBytes);

        $this->app->clear(self::EVENT_VAR_KEY);
        $this->app->clear(self::VERIFICATION_VAR_KEY);
        $this->app->clear(self::PROBLEM_VAR_KEY);
        $this->app->clear(self::REPLAY_KEY_VAR_KEY);
        $this->app->clear(self::REPLAY_TOKEN_VAR_KEY);
        $this->app->clear(self::ACTIVE_MIDDLEWARE_VAR_KEY);

        try {
            $request = $this->app->request();
            $method = $this->resolveRawMethod($request->method);
            $headers = $this->resolveRequestHeaders();
            $rawQueryString = $this->resolveRawQueryString($request->url);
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
                $this->maxBodyBytes
            );

            $rawBody = $this->resolveBoundedRawBody($request);

            $nowSeconds = $this->clock !== null ? ($this->clock)() : null;
            $verified = PaymosWebhookVerifier::verifyHttpRequest(
                $method,
                $headers,
                $rawBody,
                $this->webhookSecret,
                $this->previousWebhookSecret,
                $this->toleranceSeconds,
                $nowSeconds,
                $queryParams,
                $this->requireKnownEventType,
                $this->maxBodyBytes,
                $rawQueryString,
                $this->expectedEnvironment,
                true
            );

            $event = $verified['event'];

            if ($this->replayStore !== null) {
                $replayKey = self::buildReplayKey($event, $this->expectedEnvironment);
                $leaseToken = bin2hex(random_bytes(16));
                if (!$this->replayStore->acquire($replayKey, $this->replayTtlSeconds, $leaseToken)) {
                    throw new WebhookVerificationException(
                        PaymosWebhookVerifier::problemForFailure(409),
                        'duplicate_event'
                    );
                }
                $this->app->set(self::REPLAY_KEY_VAR_KEY, $replayKey);
                $this->app->set(self::REPLAY_TOKEN_VAR_KEY, $leaseToken);
            }

            $this->app->set(self::EVENT_VAR_KEY, $event);
            $this->app->set(self::VERIFICATION_VAR_KEY, $verified['verification']);
            $this->app->set(self::ACTIVE_MIDDLEWARE_VAR_KEY, $this);

            return true;
        } catch (WebhookVerificationException $e) {
            return $this->rejectWithProblem($e->getProblemDetails());
        } catch (\Throwable) {
            return $this->rejectWithProblem(
                PaymosProblemDetails::create(
                    500,
                    'webhook_processing_error',
                    'Unable to process webhook request.',
                    'Internal Server Error'
                )
            );
        }
    }

    /**
     * FlightPHP v3 after() middleware hook.
     *
     * Automatically rolls back replay state when the route handler responded with 5xx,
     * and scrubs configured secrets + Paymos credential prefixes from text/JSON responses
     * without stripping valid whitespace (\n/\r/\t), matching benign JSON fields like "token",
     * touching binary responses, or flattening multi-value headers.
     *
     * @param array<int|string, mixed> $params
     */
    public function after(array $params): void
    {
        $response = $this->app->response();

        if ($response->status() >= 500) {
            $this->rollbackReplay();
        }
        $this->app->clear(self::ACTIVE_MIDDLEWARE_VAR_KEY);

        $this->scrubResponseHeaders($response);

        $contentType = '';
        foreach ($response->headers() as $hName => $hVal) {
            if (is_string($hName) && strcasecmp($hName, 'Content-Type') === 0) {
                if (is_string($hVal)) {
                    $contentType = $hVal;
                } elseif (is_array($hVal) && isset($hVal[0]) && is_string($hVal[0])) {
                    $contentType = $hVal[0];
                }
                break;
            }
        }
        $body = $response->getBody();
        if (
            $body !== ''
            && !self::isBinaryResponse($contentType, $body)
        ) {
            $scrubbedBody = $this->scrubResponseText($body);
            if ($scrubbedBody !== $body) {
                $response->write($scrubbedBody, true);
            }
        }
    }

    /**
     * Strip sensitive auth/signature headers and scrub configured secrets from response headers
     * without flattening multi-value header lists (such as Set-Cookie).
     */
    public function scrubResponseHeaders(Response $response): void
    {
        $headers = $response->headers();
        $headersChanged = false;
        $sanitizedHeaders = [];

        foreach ($headers as $name => $value) {
            if (!is_string($name)) {
                continue;
            }
            $lower = strtolower($name);
            if (
                $lower === 'x-webhook-signature'
                || $lower === 'authorization'
                || $lower === 'proxy-authorization'
            ) {
                $headersChanged = true;
                continue;
            }
            if (is_string($value)) {
                $scrubbed = $this->scrubResponseText($value);
                if ($scrubbed !== $value) {
                    $headersChanged = true;
                }
                $sanitizedHeaders[$name] = $scrubbed;
            } elseif (is_array($value)) {
                $cleanList = [];
                foreach ($value as $item) {
                    if (is_string($item)) {
                        $scrubbed = $this->scrubResponseText($item);
                        if ($scrubbed !== $item) {
                            $headersChanged = true;
                        }
                        $cleanList[] = $scrubbed;
                    } else {
                        $cleanList[] = $item;
                    }
                }
                $sanitizedHeaders[$name] = $cleanList;
            } else {
                $sanitizedHeaders[$name] = $value;
            }
        }

        if ($headersChanged) {
            self::replaceResponseHeadersPreservingMultiValue($response, $sanitizedHeaders);
        }
    }

    /**
     * Targeted response scrubber: removes ONLY configured active secrets (raw, JSON-escaped,
     * URL-encoded, base64), Paymos credential prefixes (sk_*, whsec_*, rk_*, pk_*, rs_*),
     * and Authorization: HMAC-SHA256 tokens while preserving \n/\r/\t and benign JSON fields
     * such as {"received":true,"token":"USDT"}.
     */
    public function scrubResponseText(string $text): string
    {
        if ($text === '') {
            return '';
        }

        $out = $text;
        $needles = $this->expandSecretNeedles($this->collectActiveSecrets());
        foreach ($needles as $needle) {
            if (str_contains($out, $needle)) {
                $out = str_replace($needle, PaymosRedactor::REDACTED, $out);
            }
        }

        $out = (string) preg_replace(
            self::PAYMOS_AUTH_SCRUB_RE,
            'Authorization: HMAC-SHA256 ' . PaymosRedactor::REDACTED,
            $out
        );

        $out = (string) preg_replace_callback(
            self::PAYMOS_CREDENTIAL_SCRUB_RE,
            static function (array $match): string {
                $token = $match[0];
                if (preg_match(self::MASKED_PK_RE, $token) === 1) {
                    return $token;
                }

                return PaymosRedactor::REDACTED;
            },
            $out
        );

        return $out;
    }

    /**
     * Idempotently release the acquired replay key using its bound 128-bit lease token.
     */
    public function rollbackReplay(): void
    {
        if ($this->replayStore === null) {
            return;
        }
        $replayKey = $this->app->get(self::REPLAY_KEY_VAR_KEY);
        $leaseToken = $this->app->get(self::REPLAY_TOKEN_VAR_KEY);
        if (is_string($replayKey) && $replayKey !== '') {
            $this->app->clear(self::REPLAY_KEY_VAR_KEY);
            $this->app->clear(self::REPLAY_TOKEN_VAR_KEY);
            $this->replayStore->release($replayKey, is_string($leaseToken) ? $leaseToken : null);
        }
    }

    /**
     * Build the environment-scoped replay key: "<live|test>:<event_id>".
     *
     * @param array<string, mixed> $event
     */
    public static function buildReplayKey(array $event, ?string $expectedEnvironment = null): string
    {
        $isTest = false;
        if (isset($event['data']) && is_array($event['data']) && array_key_exists('is_test', $event['data']) && is_bool($event['data']['is_test'])) {
            $isTest = $event['data']['is_test'];
        } elseif ($expectedEnvironment === 'sandbox') {
            $isTest = true;
        }

        $prefix = $isTest ? 'test' : 'live';
        $eventId = isset($event['event_id']) && is_string($event['event_id']) ? $event['event_id'] : '';

        return $prefix . ':' . $eventId;
    }

    /**
     * Extract all request headers from $_SERVER, getallheaders(), and Flight Request without losing duplicates.
     *
     * @return list<array{0:string, 1:string}>
     */
    public static function extractServerHeaders(Engine $app): array
    {
        $pairs = [];
        $seenNormalized = [];

        $record = static function (string $headerName, string $value, bool $dedupeExact) use (&$pairs, &$seenNormalized): void {
            $lower = strtolower($headerName);
            if ($dedupeExact && isset($seenNormalized[$lower]) && in_array($value, $seenNormalized[$lower], true)) {
                return;
            }
            $pairs[] = [$headerName, $value];
            $seenNormalized[$lower][] = $value;
        };

        foreach ($_SERVER as $key => $value) {
            if (!is_string($key)) {
                continue;
            }
            if (str_starts_with($key, 'HTTP_')) {
                $headerName = str_replace(' ', '-', ucwords(str_replace('_', ' ', strtolower(substr($key, 5)))));
                if (is_array($value)) {
                    foreach ($value as $item) {
                        if (is_string($item) || is_int($item)) {
                            $record($headerName, (string) $item, false);
                        }
                    }
                } elseif (is_string($value) || is_int($value)) {
                    $record($headerName, (string) $value, false);
                }
            }
        }

        $cgiMap = [
            'CONTENT_TYPE'      => 'Content-Type',
            'CONTENT_LENGTH'    => 'Content-Length',
            'CONTENT_ENCODING'  => 'Content-Encoding',
            'TRANSFER_ENCODING' => 'Transfer-Encoding',
        ];
        foreach ($cgiMap as $serverKey => $headerName) {
            if (!array_key_exists($serverKey, $_SERVER)) {
                continue;
            }
            $rawVal = $_SERVER[$serverKey];
            $values = is_array($rawVal) ? $rawVal : [$rawVal];
            foreach ($values as $item) {
                if (!is_string($item) && !is_int($item)) {
                    continue;
                }
                $strVal = (string) $item;
                if ($strVal === '' && ($serverKey === 'CONTENT_LENGTH' || $serverKey === 'CONTENT_TYPE')) {
                    continue;
                }
                $record($headerName, $strVal, true);
            }
        }

        // Merge getallheaders() for Apache/FPM SAPIs while deduplicating identical SAPI-mirrored entries
        if (function_exists('getallheaders')) {
            $sapiHeaders = @getallheaders();
            if (is_array($sapiHeaders)) {
                foreach ($sapiHeaders as $hName => $hVal) {
                    if (!is_string($hName) || $hName === '') {
                        continue;
                    }
                    if (is_array($hVal)) {
                        foreach ($hVal as $item) {
                            if (is_string($item) || is_int($item)) {
                                $record($hName, (string) $item, true);
                            }
                        }
                    } elseif (is_string($hVal) || is_int($hVal)) {
                        $record($hName, (string) $hVal, true);
                    }
                }
            }
        }

        $request = $app->request();
        if (!isset($seenNormalized['content-type']) && $request->type !== '') {
            $record('Content-Type', $request->type, true);
        }
        if (!isset($seenNormalized['content-length']) && $request->length > 0) {
            $record('Content-Length', (string) $request->length, true);
        }

        return $pairs;
    }

    /**
     * Read at most ($maxBodyBytes + 1) bytes from a BoundedRequest, cached Request::$body, or php://input.
     *
     * @throws WebhookVerificationException
     */
    public static function readBoundedBodyFromRequest(\flight\net\Request $request, int $maxBodyBytes): string
    {
        if ($request instanceof BoundedRequest) {
            return $request->readBoundedBody($maxBodyBytes);
        }
        if ($request->body !== '') {
            return $request->body;
        }

        $stream = @fopen('php://input', 'rb');
        if ($stream === false) {
            throw new WebhookVerificationException(
                PaymosWebhookVerifier::problemForFailure(400, 'invalid_payload'),
                'invalid_body_stream'
            );
        }

        try {
            $limit = $maxBodyBytes + 1;
            $buffer = '';
            $received = 0;

            while (!feof($stream) && $received < $limit) {
                $chunk = fread($stream, min(8192, $limit - $received));
                if ($chunk === false) {
                    throw new WebhookVerificationException(
                        PaymosWebhookVerifier::problemForFailure(400, 'invalid_payload'),
                        'invalid_body_stream'
                    );
                }
                if ($chunk === '') {
                    break;
                }
                $buffer .= $chunk;
                $received += strlen($chunk);
            }

            return $buffer;
        } finally {
            fclose($stream);
        }
    }

    /**
     * @return array<string, mixed>
     */
    public function __debugInfo(): array
    {
        return [
            'webhookSecret'         => $this->webhookSecret !== null ? PaymosRedactor::REDACTED : null,
            'previousWebhookSecret' => $this->previousWebhookSecret !== null ? PaymosRedactor::REDACTED : null,
            'toleranceSeconds'      => $this->toleranceSeconds,
            'expectedEnvironment'   => $this->expectedEnvironment,
            'hasReplayStore'        => $this->replayStore !== null,
            'replayTtlSeconds'      => $this->replayTtlSeconds,
            'requireKnownEventType' => $this->requireKnownEventType,
            'maxBodyBytes'          => $this->maxBodyBytes,
        ];
    }

    private function rejectWithProblem(PaymosProblemDetails $problem): bool
    {
        $scrubbed = PaymosFlightPlugin::applyProblemToResponse(
            $this->app,
            $problem,
            $this->collectActiveSecrets()
        );
        $this->app->set(self::PROBLEM_VAR_KEY, $scrubbed);

        return false;
    }

    private function resolveRawMethod(string $requestMethod): string
    {
        if ($this->methodResolver !== null) {
            return (string) ($this->methodResolver)();
        }
        if (isset($_SERVER['REQUEST_METHOD']) && is_string($_SERVER['REQUEST_METHOD']) && $_SERVER['REQUEST_METHOD'] !== '') {
            return $_SERVER['REQUEST_METHOD'];
        }

        return $requestMethod;
    }

    /**
     * @return array<int|string, mixed>
     */
    private function resolveRequestHeaders(): array
    {
        if ($this->headersResolver !== null) {
            return ($this->headersResolver)();
        }

        return self::extractServerHeaders($this->app);
    }

    private function resolveRawQueryString(string $requestUrl): ?string
    {
        if (isset($_SERVER['QUERY_STRING']) && is_string($_SERVER['QUERY_STRING']) && $_SERVER['QUERY_STRING'] !== '') {
            return $_SERVER['QUERY_STRING'];
        }
        $qPos = strpos($requestUrl, '?');
        if ($qPos !== false) {
            return substr($requestUrl, $qPos + 1);
        }

        return null;
    }

    /**
     * @throws WebhookVerificationException
     */
    private function resolveBoundedRawBody(\flight\net\Request $request): string
    {
        if ($this->rawBodyResolver !== null) {
            return (string) ($this->rawBodyResolver)();
        }

        return self::readBoundedBodyFromRequest($request, $this->maxBodyBytes);
    }

    /**
     * @return list<string>
     */
    private function collectActiveSecrets(): array
    {
        $secrets = [];
        if (is_string($this->webhookSecret) && $this->webhookSecret !== '') {
            $secrets[] = $this->webhookSecret;
        } elseif (is_array($this->webhookSecret)) {
            foreach ($this->webhookSecret as $s) {
                if (is_string($s) && $s !== '') {
                    $secrets[] = $s;
                }
            }
        }
        if (is_string($this->previousWebhookSecret) && $this->previousWebhookSecret !== '') {
            $secrets[] = $this->previousWebhookSecret;
        }

        $config = $this->app->get('paymos.config');
        if ($config instanceof PaymosConfig) {
            foreach ($config->collectActiveSecrets() as $cfgSecret) {
                $secrets[] = $cfgSecret;
            }
        }

        return array_values(array_unique($secrets));
    }

    /**
     * Expand configured secrets into raw, JSON-escaped (all standard flag combinations),
     * C-slash-escaped, HTML-escaped, URL-encoded, and Base64 variants (longest first).
     *
     * @param list<string> $secrets
     * @return list<string>
     */
    private function expandSecretNeedles(array $secrets): array
    {
        $unique = [];
        $jsonFlagVariants = [
            0,
            JSON_UNESCAPED_SLASHES,
            JSON_UNESCAPED_UNICODE,
            JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE,
        ];
        foreach ($secrets as $secret) {
            if ($secret === '') {
                continue;
            }
            $unique[$secret] = true;
            foreach ($jsonFlagVariants as $flags) {
                $jsonEncoded = json_encode($secret, $flags);
                if (is_string($jsonEncoded) && strlen($jsonEncoded) >= 2) {
                    $inner = substr($jsonEncoded, 1, -1);
                    if ($inner !== '') {
                        $unique[$inner] = true;
                    }
                }
            }
            $cSlashed = addcslashes($secret, '"\\');
            if ($cSlashed !== '') {
                $unique[$cSlashed] = true;
            }
            $htmlQuotes = htmlspecialchars($secret, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
            if ($htmlQuotes !== '') {
                $unique[$htmlQuotes] = true;
            }
            $htmlCompat = htmlspecialchars($secret, ENT_COMPAT | ENT_SUBSTITUTE, 'UTF-8');
            if ($htmlCompat !== '') {
                $unique[$htmlCompat] = true;
            }
            $rawUrl = rawurlencode($secret);
            if ($rawUrl !== '') {
                $unique[$rawUrl] = true;
            }
            $urlEnc = urlencode($secret);
            if ($urlEnc !== '') {
                $unique[$urlEnc] = true;
            }
            $b64 = base64_encode($secret);
            if ($b64 !== '') {
                $unique[$b64] = true;
            }
        }

        $list = array_keys($unique);
        usort($list, static fn(string $a, string $b): int => strlen($b) <=> strlen($a));

        return $list;
    }

    private static function isBinaryResponse(string $contentType, string $body): bool
    {
        if ($contentType !== '' && preg_match(self::BINARY_CONTENT_TYPE_RE, trim($contentType)) === 1) {
            return true;
        }
        if (str_contains($body, "\x00") || preg_match('//u', $body) !== 1) {
            return true;
        }

        return false;
    }

    /**
     * Replace Flight Response::$headers atomically without flattening multi-value array headers.
     *
     * @param array<string, mixed> $headers
     */
    private static function replaceResponseHeadersPreservingMultiValue(Response $response, array $headers): void
    {
        $prop = new ReflectionProperty(Response::class, 'headers');
        $prop->setValue($response, $headers);
    }
}
