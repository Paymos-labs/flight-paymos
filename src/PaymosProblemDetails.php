<?php

declare(strict_types=1);

namespace Paymos\Flight;

use InvalidArgumentException;
use RuntimeException;

/**
 * Canonical RFC 9457 Problem Details envelope, bounded strict parser, and HTTP header helper.
 *
 * Security invariants:
 * - Always emits Content-Type: application/problem+json; charset=utf-8
 * - Always emits X-Content-Type-Options: nosniff and Cache-Control: no-store
 * - Strictly allows only "about:blank" or safe https://paymos.io/... type URIs
 * - Bounded (<= 1 MiB), duplicate-key-rejecting strict RFC 8259 JSON parser
 * - Preserves top-level detail, code, and field separately from per-field errors
 * - Sanitized __debugInfo() never leaks secrets
 */
final class PaymosProblemDetails
{
    public const CONTENT_TYPE = PaymosCatalog::PROBLEM_CONTENT_TYPE;
    public const MAX_FIELD_ERRORS = 50;
    public const MAX_TEXT_LENGTH = 512;
    public const MAX_UPSTREAM_BYTES = PaymosCatalog::MAX_RESPONSE_BYTES;
    public const MAX_JSON_DEPTH = 32;

    private const VALID_CODE_RE = '/\A[a-z0-9][a-z0-9_.-]{0,63}\z/';
    private const SAFE_FRAGMENT_RE = '/\A[A-Za-z0-9_.-]{1,128}\z/';
    private const RFC9110_HEADER_NAME_RE = '/\A[A-Za-z0-9!#$%&\'*+\-.^_`|~]+\z/';
    public const CANONICAL_WWW_AUTHENTICATE = 'HMAC-SHA256 realm="paymos-webhook"';
    private const SENSITIVE_HEADER_RE = '/\A(?:authorization|proxy-authorization|cookie|set-cookie|x-webhook-signature|x-.*(?:secret|token|key|signature))\z/i';

    private string $type;
    private string $title;
    private int $status;
    private string $detail;
    private ?string $code;
    private ?string $field;
    private ?string $instance;
    private ?string $traceId;

    /** @var list<array{code:string, field:?string, message:string}> */
    private array $fieldErrors;

    /** @var array<string, string> */
    private array $extraHeaders;

    /**
     * @param list<array{code:string, field:?string, message:string}> $fieldErrors
     * @param array<string, string>                                   $extraHeaders
     * @param list<string>                                            $explicitSecrets
     */
    public function __construct(
        int $status,
        ?string $code,
        string $detail,
        ?string $title = null,
        ?string $type = null,
        ?string $field = null,
        array $fieldErrors = [],
        array $extraHeaders = [],
        ?string $instance = null,
        ?string $traceId = null,
        array $explicitSecrets = []
    ) {
        $this->status = ($status >= 400 && $status <= 599) ? $status : 500;
        $this->code = ($code !== null && self::isSafeCode($code, $explicitSecrets))
            ? $code
            : self::defaultCodeForStatus($this->status);
        $this->type = ($type !== null && self::isValidTypeUri($type, $explicitSecrets))
            ? $type
            : self::problemTypeUri($this->code);

        $safeTitle = ($title !== null && trim($title) !== '')
            ? PaymosRedactor::redactAndTruncate($title, 160, $explicitSecrets)
            : '';
        $this->title = $safeTitle !== '' ? $safeTitle : PaymosCatalog::defaultStatusTitle($this->status);

        $safeDetail = PaymosRedactor::redactAndTruncate($detail, self::MAX_TEXT_LENGTH, $explicitSecrets);
        $this->detail = $safeDetail !== '' ? $safeDetail : $this->title;

        $safeField = ($field !== null && trim($field) !== '')
            ? PaymosRedactor::redactAndTruncate($field, 128, $explicitSecrets)
            : '';
        $this->field = $safeField !== '' ? $safeField : null;

        $safeInstance = ($instance !== null && trim($instance) !== '')
            ? PaymosRedactor::redactAndTruncate($instance, 256, $explicitSecrets)
            : '';
        $this->instance = $safeInstance !== '' ? $safeInstance : null;

        $safeTraceId = ($traceId !== null && trim($traceId) !== '')
            ? PaymosRedactor::redactAndTruncate($traceId, 128, $explicitSecrets)
            : '';
        $this->traceId = $safeTraceId !== '' ? $safeTraceId : null;

        $sanitizedFieldErrors = [];
        foreach (array_slice($fieldErrors, 0, self::MAX_FIELD_ERRORS) as $item) {
            if (!is_array($item)) {
                continue;
            }
            $eCode = isset($item['code']) && is_string($item['code']) ? $item['code'] : null;
            $eMsg = isset($item['message']) && is_string($item['message']) ? $item['message'] : null;
            $eField = isset($item['field']) && is_string($item['field']) ? $item['field'] : null;
            if ($eCode === null || $eMsg === null) {
                continue;
            }
            $safeMsg = PaymosRedactor::redactAndTruncate($eMsg, 240, $explicitSecrets);
            if ($safeMsg === '') {
                continue;
            }
            $safeItemCode = self::isSafeCode($eCode, $explicitSecrets) ? $eCode : $this->code;
            $safeItemField = $eField !== null ? PaymosRedactor::redactAndTruncate($eField, 128, $explicitSecrets) : '';
            $sanitizedFieldErrors[] = [
                'code'    => $safeItemCode,
                'field'   => $safeItemField !== '' ? $safeItemField : null,
                'message' => $safeMsg,
            ];
        }
        $this->fieldErrors = $sanitizedFieldErrors;

        $sanitizedExtraHeaders = [];
        $seenHeaderLower = [];
        $protected = ['content-type', 'x-content-type-options', 'cache-control'];
        foreach ($extraHeaders as $hName => $hValue) {
            if (!is_string($hName) || !is_string($hValue)) {
                continue;
            }
            if (preg_match(self::RFC9110_HEADER_NAME_RE, $hName) !== 1) {
                continue;
            }
            if (PaymosRedactor::containsControlChar($hValue)) {
                continue;
            }
            $lower = strtolower($hName);
            if (in_array($lower, $protected, true) || preg_match(self::SENSITIVE_HEADER_RE, $lower) === 1) {
                continue;
            }
            if ($lower === 'www-authenticate') {
                if ($hValue !== self::CANONICAL_WWW_AUTHENTICATE) {
                    continue;
                }
                $resolvedValue = $hValue;
            } else {
                $resolvedValue = PaymosRedactor::redactSecrets($hValue, $explicitSecrets);
            }
            if (isset($seenHeaderLower[$lower])) {
                unset($sanitizedExtraHeaders[$seenHeaderLower[$lower]]);
            }
            $seenHeaderLower[$lower] = $hName;
            $sanitizedExtraHeaders[$hName] = $resolvedValue;
        }
        $this->extraHeaders = $sanitizedExtraHeaders;
    }

    /**
     * Build a caller-safe local RFC 9457 Problem Details envelope with fixed detail string.
     *
     * @param array<string, string> $extraHeaders
     */
    public static function create(
        int $status,
        string $code,
        string $detail,
        ?string $title = null,
        array $extraHeaders = []
    ): self {
        return new self(
            $status,
            $code,
            $detail,
            $title,
            self::problemTypeUri($code),
            null,
            [],
            $extraHeaders
        );
    }

    /**
     * Strictly parse an RFC 9457 Problem Details JSON body (rejecting duplicate keys,
     * excess depth, invalid type URIs, and > 1 MiB bodies). Returns null on invalid payloads.
     *
     * @param list<string> $explicitSecrets
     */
    public static function parseStrict(
        string $rawBody,
        ?int $expectedStatus = null,
        array $explicitSecrets = []
    ): ?self {
        if (trim($rawBody) === '' || strlen($rawBody) > self::MAX_UPSTREAM_BYTES) {
            return null;
        }
        if ($expectedStatus !== null && ($expectedStatus < 400 || $expectedStatus > 599)) {
            return null;
        }

        try {
            $parsed = PaymosWebhookVerifier::strictJsonDecode($rawBody, self::MAX_JSON_DEPTH);
        } catch (RuntimeException) {
            return null;
        }

        if (!$parsed['is_object'] || !is_array($parsed['value'])) {
            return null;
        }
        $decoded = $parsed['value'];

        $bodyStatus = null;
        if (array_key_exists('status', $decoded) && $decoded['status'] !== null) {
            if (!is_int($decoded['status']) || $decoded['status'] < 400 || $decoded['status'] > 599) {
                return null;
            }
            $bodyStatus = $decoded['status'];
            if ($expectedStatus !== null && $bodyStatus !== $expectedStatus) {
                return null;
            }
        }

        $resolvedStatus = $bodyStatus ?? $expectedStatus;
        if ($resolvedStatus === null || $resolvedStatus < 400 || $resolvedStatus > 599) {
            return null;
        }

        $rawType = $decoded['type'] ?? null;
        if ($rawType === null) {
            $resolvedType = 'about:blank';
        } elseif (is_string($rawType) && self::isValidTypeUri($rawType, $explicitSecrets)) {
            $resolvedType = $rawType;
        } else {
            return null;
        }

        $rawCode = $decoded['code'] ?? null;
        if ($rawCode !== null && (!is_string($rawCode) || !self::isSafeCode($rawCode, $explicitSecrets))) {
            return null;
        }

        foreach (['title', 'detail', 'field', 'instance', 'trace_id'] as $optKey) {
            if (array_key_exists($optKey, $decoded) && $decoded[$optKey] !== null && !is_string($decoded[$optKey])) {
                return null;
            }
        }

        $rawTitle = isset($decoded['title']) && is_string($decoded['title']) ? $decoded['title'] : null;
        $rawDetail = isset($decoded['detail']) && is_string($decoded['detail']) ? $decoded['detail'] : null;
        $rawField = isset($decoded['field']) && is_string($decoded['field']) ? $decoded['field'] : null;
        $rawInstance = isset($decoded['instance']) && is_string($decoded['instance']) ? $decoded['instance'] : null;
        $rawTraceId = isset($decoded['trace_id']) && is_string($decoded['trace_id']) ? $decoded['trace_id'] : null;

        $cleanedTitle = $rawTitle !== null ? PaymosRedactor::redactAndTruncate($rawTitle, 160, $explicitSecrets) : '';
        $cleanedDetail = $rawDetail !== null ? PaymosRedactor::redactAndTruncate($rawDetail, self::MAX_TEXT_LENGTH, $explicitSecrets) : '';

        $parsedFieldErrors = [];
        if (array_key_exists('errors', $decoded) && $decoded['errors'] !== null) {
            $rawObj = $parsed['raw_object'];
            if (
                !$rawObj instanceof \stdClass
                || !property_exists($rawObj, 'errors')
                || !is_array($rawObj->errors)
                || !is_array($decoded['errors'])
                || !array_is_list($decoded['errors'])
            ) {
                return null;
            }
            if (count($decoded['errors']) > self::MAX_FIELD_ERRORS) {
                return null;
            }
            foreach ($decoded['errors'] as $item) {
                if (!is_array($item)) {
                    return null;
                }
                $eCode = $item['code'] ?? null;
                $eMsg = $item['message'] ?? null;
                $eField = $item['field'] ?? null;
                if (!is_string($eCode) || !is_string($eMsg) || !self::isSafeCode($eCode, $explicitSecrets)) {
                    return null;
                }
                if ($eField !== null && !is_string($eField)) {
                    return null;
                }
                $safeMsg = PaymosRedactor::redactAndTruncate($eMsg, 240, $explicitSecrets);
                if ($safeMsg === '') {
                    return null;
                }
                $safeItemField = $eField !== null ? PaymosRedactor::redactAndTruncate($eField, 128, $explicitSecrets) : '';
                $parsedFieldErrors[] = [
                    'code'    => $eCode,
                    'field'   => $safeItemField !== '' ? $safeItemField : null,
                    'message' => $safeMsg,
                ];
            }
        }

        if ($cleanedTitle === '' && $cleanedDetail === '' && $rawCode === null && $parsedFieldErrors === []) {
            return null;
        }

        $safeTitle = $cleanedTitle !== '' ? $cleanedTitle : PaymosCatalog::defaultStatusTitle($resolvedStatus);
        $safeDetail = $cleanedDetail !== '' ? $cleanedDetail : $safeTitle;

        return new self(
            $resolvedStatus,
            $rawCode,
            $safeDetail,
            $safeTitle,
            $resolvedType,
            $rawField,
            $parsedFieldErrors,
            [],
            $rawInstance,
            $rawTraceId,
            $explicitSecrets
        );
    }

    /**
     * Parse and sanitize an upstream Paymos API RFC 9457 Problem Details body (flat or multi-error),
     * falling back to a fixed safe summary without ever leaking raw upstream bodies or secrets.
     *
     * @param list<string> $explicitSecrets
     */
    public static function fromUpstream(int $httpStatus, string $rawBody, array $explicitSecrets = []): self
    {
        $resolvedStatus = ($httpStatus >= 400 && $httpStatus <= 599) ? $httpStatus : 502;
        $strict = self::parseStrict($rawBody, $resolvedStatus, $explicitSecrets);
        if ($strict !== null) {
            return $strict;
        }

        $fallbackCode = self::defaultCodeForStatus($resolvedStatus);
        $fallbackTitle = PaymosCatalog::defaultStatusTitle($resolvedStatus);

        return new self(
            $resolvedStatus,
            $fallbackCode,
            "Paymos API returned HTTP {$resolvedStatus} ({$fallbackTitle}).",
            $fallbackTitle,
            self::problemTypeUri($fallbackCode)
        );
    }

    /**
     * @param list<string> $explicitSecrets
     */
    public static function isSafeCode(mixed $code, array $explicitSecrets = []): bool
    {
        if (!is_string($code) || preg_match(self::VALID_CODE_RE, $code) !== 1) {
            return false;
        }
        if (PaymosRedactor::containsAnchoredSecretPrefix($code)) {
            return false;
        }

        return PaymosRedactor::redactSecrets($code, $explicitSecrets) === $code;
    }

    /**
     * Validate that a Problem Details type URI is strictly "about:blank" or a safe https://paymos.io/... URI.
     *
     * @param list<string> $explicitSecrets
     */
    public static function isValidTypeUri(mixed $uri, array $explicitSecrets = []): bool
    {
        if (!is_string($uri) || $uri === '' || strlen($uri) > self::MAX_TEXT_LENGTH) {
            return false;
        }
        if ($uri === 'about:blank') {
            return true;
        }
        if (preg_match('/\A[\x00-\x7F]*\z/', $uri) !== 1 || PaymosRedactor::containsControlChar($uri)) {
            return false;
        }
        if (strpbrk($uri, "\\@? \t;") !== false) {
            return false;
        }
        if (!str_starts_with($uri, 'https://paymos.io')) {
            return false;
        }

        $rest = substr($uri, strlen('https://paymos.io'));
        $fragmentPart = null;
        if ($rest === '') {
            $pathPart = '/';
        } elseif (str_starts_with($rest, '/')) {
            if (str_contains($rest, '#')) {
                [$pathPart, $fragmentPart] = explode('#', $rest, 2);
            } else {
                $pathPart = $rest;
            }
        } elseif (str_starts_with($rest, '#')) {
            $pathPart = '/';
            $fragmentPart = substr($rest, 1);
        } else {
            return false;
        }

        $parsed = parse_url($uri);
        if (
            !is_array($parsed)
            || ($parsed['scheme'] ?? '') !== 'https'
            || ($parsed['host'] ?? '') !== 'paymos.io'
            || isset($parsed['port'])
            || isset($parsed['user'])
            || isset($parsed['pass'])
            || isset($parsed['query'])
        ) {
            return false;
        }

        try {
            PaymosSigner::validateApiPath($pathPart);
        } catch (InvalidArgumentException) {
            return false;
        }

        if ($fragmentPart !== null && preg_match(self::SAFE_FRAGMENT_RE, $fragmentPart) !== 1) {
            return false;
        }

        try {
            $inspection = PaymosSigner::inspectMultiPassPercent($uri);
        } catch (InvalidArgumentException) {
            return false;
        }
        if ($inspection['exceeded']) {
            return false;
        }
        foreach ($inspection['passes'] as $candidate) {
            if (
                PaymosRedactor::containsControlChar($candidate)
                || PaymosRedactor::containsAnchoredSecretPrefix($candidate)
                || PaymosRedactor::redactSecrets($candidate, $explicitSecrets) !== $candidate
            ) {
                return false;
            }
        }

        return true;
    }

    public static function problemTypeUri(?string $code): string
    {
        if ($code !== null && self::isSafeCode($code)) {
            return PaymosCatalog::PROBLEM_TYPE_PREFIX . $code;
        }

        return PaymosCatalog::ERROR_CODES_DOCS_URL;
    }

    public static function defaultCodeForStatus(int $status): string
    {
        $mapped = PaymosCatalog::httpErrorCategory($status);
        if ($mapped !== null) {
            return $mapped;
        }

        return match ($status) {
            405     => 'method_not_allowed',
            413     => 'payload_too_large',
            415     => 'unsupported_media_type',
            422     => 'validation',
            502     => 'bad_gateway',
            504     => 'request_timeout',
            default => $status >= 500 ? 'upstream_error' : 'api_error',
        };
    }

    public function getType(): string
    {
        return $this->type;
    }

    public function getTitle(): string
    {
        return $this->title;
    }

    public function getStatus(): int
    {
        return $this->status;
    }

    public function getDetail(): string
    {
        return $this->detail;
    }

    public function getCode(): ?string
    {
        return $this->code;
    }

    public function getField(): ?string
    {
        return $this->field;
    }

    public function getInstance(): ?string
    {
        return $this->instance;
    }

    public function getTraceId(): ?string
    {
        return $this->traceId;
    }

    /**
     * @return list<array{code:string, field:?string, message:string}>
     */
    public function getFieldErrors(): array
    {
        return $this->fieldErrors;
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        $payload = [
            'type'   => $this->type,
            'title'  => $this->title,
            'status' => $this->status,
            'detail' => $this->detail,
        ];

        if ($this->code !== null) {
            $payload['code'] = $this->code;
        }
        if ($this->field !== null) {
            $payload['field'] = $this->field;
        }
        if ($this->instance !== null) {
            $payload['instance'] = $this->instance;
        }
        if ($this->traceId !== null) {
            $payload['trace_id'] = $this->traceId;
        }
        if ($this->fieldErrors !== []) {
            $serialized = [];
            foreach ($this->fieldErrors as $item) {
                $entry = ['code' => $item['code']];
                if ($item['field'] !== null) {
                    $entry['field'] = $item['field'];
                }
                $entry['message'] = $item['message'];
                $serialized[] = $entry;
            }
            $payload['errors'] = $serialized;
        }

        return $payload;
    }

    /**
     * Mandatory RFC 9457 security response headers plus validated safe extra headers.
     *
     * @return array<string, string>
     */
    public function getHeaders(): array
    {
        $headers = [
            'Content-Type'           => self::CONTENT_TYPE,
            'X-Content-Type-Options' => 'nosniff',
            'Cache-Control'          => 'no-store',
        ];

        $protected = ['content-type', 'x-content-type-options', 'cache-control'];
        $seenLower = [];
        foreach ($this->extraHeaders as $name => $value) {
            if (!is_string($name) || !is_string($value)) {
                continue;
            }
            if (preg_match(self::RFC9110_HEADER_NAME_RE, $name) !== 1) {
                continue;
            }
            if (PaymosRedactor::containsControlChar($value)) {
                continue;
            }
            $lower = strtolower($name);
            if (in_array($lower, $protected, true) || preg_match(self::SENSITIVE_HEADER_RE, $lower) === 1) {
                continue;
            }
            if ($lower === 'www-authenticate') {
                if ($value !== self::CANONICAL_WWW_AUTHENTICATE) {
                    continue;
                }
                $resolvedValue = $value;
            } else {
                $resolvedValue = PaymosRedactor::redactSecrets($value);
            }
            if (isset($seenLower[$lower])) {
                unset($headers[$seenLower[$lower]]);
            }
            $seenLower[$lower] = $name;
            $headers[$name] = $resolvedValue;
        }

        return $headers;
    }

    public function toJson(): string
    {
        return json_encode(
            $this->toArray(),
            JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE
        );
    }

    public function toSafeSummary(): string
    {
        $parts = ['HTTP ' . $this->status];
        if ($this->code !== null) {
            $parts[] = '[' . $this->code . ']';
        }
        $parts[] = $this->detail !== '' ? $this->detail : $this->title;
        $summary = implode(' ', $parts);

        if ($this->field !== null) {
            $summary .= ' (field: ' . $this->field . ')';
        } elseif ($this->fieldErrors !== []) {
            $count = count($this->fieldErrors);
            $noun = $count === 1 ? 'field error' : 'field errors';
            $summary .= " ({$count} {$noun})";
        }

        return $summary;
    }

    /**
     * @return array{status:int, headers:array<string, string>, body:string}
     */
    public function toHttpResponse(): array
    {
        return [
            'status'  => $this->status,
            'headers' => $this->getHeaders(),
            'body'    => $this->toJson(),
        ];
    }

    /**
     * Sanitized debug representation preventing accidental secret leakage in var_dump()/logs.
     *
     * @return array<string, mixed>
     */
    public function __debugInfo(): array
    {
        return [
            'type'         => $this->type,
            'title'        => PaymosRedactor::redactAndTruncate($this->title, 160),
            'status'       => $this->status,
            'detail'       => PaymosRedactor::redactAndTruncate($this->detail, self::MAX_TEXT_LENGTH),
            'code'         => $this->code,
            'field'        => $this->field !== null ? PaymosRedactor::redactAndTruncate($this->field, 128) : null,
            'instance'     => $this->instance !== null ? PaymosRedactor::redactAndTruncate($this->instance, 256) : null,
            'trace_id'     => $this->traceId !== null ? PaymosRedactor::redactAndTruncate($this->traceId, 128) : null,
            'errors_count' => count($this->fieldErrors),
        ];
    }
}
