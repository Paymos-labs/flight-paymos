<?php

declare(strict_types=1);

namespace Paymos\Flight\Http;

use flight\net\Request;
use InvalidArgumentException;
use Paymos\Flight\PaymosCatalog;

/**
 * Bounded FlightPHP v3 Request subclass preventing unbounded php://input buffering and
 * eager json_decode() allocations on Paymos webhook routes while delegating non-webhook
 * routes completely to standard flight\net\Request behavior.
 *
 * Security invariants:
 * - Normalizes subdirectory deployments (stripping dirname(SCRIPT_NAME) identically to
 *   flight\net\Request::init()) before checking $deferBodyPredicate.
 * - On Paymos webhook routes ($isWebhookRequest === true), defers body reading, skips
 *   Flight's eager json_decode(), and caps getBody() strictly to ($maxBodyBytes + 1) bytes
 *   in 8 KiB chunks via fopen()/fread().
 * - On non-webhook routes ($isWebhookRequest === false), delegates directly to parent::init()
 *   and parent::getBody() so legitimate > 1 MiB JSON payloads and $req->data are never altered.
 */
final class BoundedRequest extends Request
{
    private int $maxBodyBytes;
    private string $boundedStreamPath;

    /** @var (callable(string): bool)|null */
    private $deferBodyPredicate;

    private bool $isWebhookRequest = false;
    private bool $bodyRead = false;
    private bool $bodyTruncated = false;

    /**
     * @param array<string, mixed>          $config
     * @param (callable(string): bool)|null $deferBodyPredicate
     * @throws InvalidArgumentException
     */
    public function __construct(
        array $config = [],
        int $maxBodyBytes = PaymosCatalog::MAX_WEBHOOK_BODY_BYTES,
        ?callable $deferBodyPredicate = null,
        string $streamPath = 'php://input'
    ) {
        if ($maxBodyBytes < 1) {
            throw new InvalidArgumentException('maxBodyBytes must be >= 1.');
        }
        if ($streamPath === '' || str_contains($streamPath, "\x00")) {
            throw new InvalidArgumentException('streamPath must be a valid non-empty stream URI.');
        }

        $this->maxBodyBytes = $maxBodyBytes;
        $this->deferBodyPredicate = $deferBodyPredicate;
        $this->boundedStreamPath = $streamPath;

        parent::__construct($config);
    }

    /**
     * Normalize a raw REQUEST_URI by stripping the subdirectory SCRIPT_NAME base identically
     * to flight\net\Request::__construct() + Request::init().
     */
    public static function normalizeUrlForRouting(string $rawUrl, ?string $base = null): string
    {
        $url = str_contains($rawUrl, '@') ? str_replace('@', '%40', $rawUrl) : $rawUrl;

        if ($base === null) {
            $scriptName = isset($_SERVER['SCRIPT_NAME']) && is_string($_SERVER['SCRIPT_NAME'])
                ? $_SERVER['SCRIPT_NAME']
                : '';
            if (str_contains($scriptName, ' ') || str_contains($scriptName, '\\')) {
                $scriptName = str_replace(['\\', ' '], ['/', '%20'], $scriptName);
            }
            $base = dirname($scriptName);
            if ($base === '\\' || $base === '.') {
                $base = '/';
            }
        }

        if ($base !== '/' && $base !== '' && str_starts_with($url, $base)) {
            $url = substr($url, strlen($base));
        }

        if ($url === '') {
            return '/';
        }

        return $url;
    }

    /**
     * Override Flight Request::init() so ONLY Paymos webhook routes defer body reading and
     * skip eager json_decode(); all non-webhook routes delegate cleanly to parent::init().
     *
     * @param array<string, mixed> $properties
     */
    public function init(array $properties = []): self
    {
        $origType = isset($properties['type']) && is_string($properties['type'])
            ? $properties['type']
            : ($this->type ?? '');
        $origMethod = isset($properties['method']) && is_string($properties['method'])
            ? $properties['method']
            : ($this->method ?? 'GET');
        $rawUrl = isset($properties['url']) && is_string($properties['url'])
            ? $properties['url']
            : ($this->url ?? '/');
        $rawBase = isset($properties['base']) && is_string($properties['base'])
            ? $properties['base']
            : null;
        $normalizedUrl = self::normalizeUrlForRouting($rawUrl, $rawBase);

        $this->isWebhookRequest = ($this->deferBodyPredicate !== null && ($this->deferBodyPredicate)($normalizedUrl));

        if ($this->isWebhookRequest) {
            $adjusted = $properties;
            $adjusted['type'] = '';
            // Prevent parent::init() from invoking parseRequestBodyForHttpMethods() on PUT/DELETE/PATCH
            if (in_array(strtoupper($origMethod), ['PUT', 'DELETE', 'PATCH'], true)) {
                $adjusted['method'] = 'GET';
            }
            parent::init($adjusted);
            $this->type = $origType;
            $this->method = $origMethod;

            return $this;
        }

        return parent::init($properties);
    }

    /**
     * Enforce bounded streaming ONLY on webhook routes; delegate non-webhook routes to parent::getBody().
     */
    public function getBody(): string
    {
        if ($this->isWebhookRequest) {
            return $this->readBoundedBody($this->maxBodyBytes);
        }
        if ($this->boundedStreamPath === 'php://input') {
            return parent::getBody();
        }
        if ($this->body !== '') {
            return $this->body;
        }
        $method = strtoupper($this->method ?? self::getMethod());
        if (!in_array($method, ['POST', 'PUT', 'DELETE', 'PATCH'], true)) {
            return '';
        }
        $raw = @file_get_contents($this->boundedStreamPath);
        $this->body = is_string($raw) ? $raw : '';

        return $this->body;
    }

    public function isWebhookRequest(): bool
    {
        return $this->isWebhookRequest;
    }

    /**
     * Read raw request body bounded strictly to (min($this->maxBodyBytes, $maxBytes) + 1) bytes.
     *
     * @throws InvalidArgumentException
     */
    public function readBoundedBody(int $maxBytes): string
    {
        if ($maxBytes < 1) {
            throw new InvalidArgumentException('maxBytes must be >= 1.');
        }

        $effectiveMax = min($this->maxBodyBytes, $maxBytes);
        if ($this->body !== '') {
            if (strlen($this->body) > $effectiveMax) {
                $this->bodyTruncated = true;
            }
            $this->bodyRead = true;

            return $this->body;
        }
        if ($this->bodyRead) {
            return $this->body;
        }

        $method = strtoupper($this->method ?? self::getMethod());
        if (!in_array($method, ['POST', 'PUT', 'DELETE', 'PATCH'], true)) {
            $this->bodyRead = true;

            return '';
        }

        $stream = @fopen($this->boundedStreamPath, 'rb');
        if ($stream === false) {
            $this->bodyRead = true;

            return '';
        }

        $limit = $effectiveMax + 1;
        $buffer = '';
        $received = 0;

        try {
            while (!feof($stream) && $received < $limit) {
                $chunk = fread($stream, min(8192, $limit - $received));
                if ($chunk === false || $chunk === '') {
                    break;
                }
                $buffer .= $chunk;
                $received += strlen($chunk);
            }
        } finally {
            fclose($stream);
        }

        if ($received > $effectiveMax) {
            $this->bodyTruncated = true;
        }
        $this->body = $buffer;
        $this->bodyRead = true;

        return $buffer;
    }

    public function getMaxBodyBytes(): int
    {
        return $this->maxBodyBytes;
    }

    public function isBodyTruncated(): bool
    {
        return $this->bodyTruncated;
    }
}
