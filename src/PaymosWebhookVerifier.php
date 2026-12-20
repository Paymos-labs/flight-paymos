<?php

declare(strict_types=1);

namespace Paymos\Flight;

use InvalidArgumentException;
use RuntimeException;

/**
 * Constant-time, fail-closed Paymos X-Webhook-Signature verifier, HTTP framing guard,
 * and strict RFC 8259 JSON envelope validator.
 *
 * Security invariants:
 * - Strictly accepts ONLY X-Webhook-Signature: t={unix},v1={64-lower-hex}[,v1=...] (t > 0).
 * - Constant-time hash_equals() across ALL (secret, v1) pairs with ZERO short-circuiting.
 * - Supports primary + rotated previousSecret (both whsec_*).
 * - Uses a non-prefixed dummy HMAC pad ('paymos-flight-constant-work-pad') and fails closed
 *   whenever primary secret is empty/invalid even if previousSecret is set -> uniform 401.
 * - Strict tolerance bounds: 0..86400 seconds (explicitly allowing 0).
 * - HTTP framing enforcement:
 *   - 405 + Allow: POST for non-POST & method override headers / _method query/body parameters
 *   - 413 (1 MiB cap) checked strictly BEFORE 415 (Content-Type / Content-Encoding)
 *   - 415 for missing/invalid/non-JSON Content-Type or non-"identity" Content-Encoding
 *   - 400 for CL+TE conflict, invalid TE/CL, malformed headers, forbidden signature aliases,
 *     and duplicate X-Webhook-Signature headers (including O(N) comma-joined duplicates)
 * - Strict RFC 8259 JSON parser rejecting duplicate keys (including \uXXXX escapes), depth > 32,
 *   numeric tokens > 64 chars / exponent > 10000, lone surrogates, and embedded NUL bytes.
 * - Strict string-only monetary fields, numeric applied_fee_percent/customer_fee_percent (0..100),
 *   and invoice.paid_late preservation of expired/underpaid status with paid_late_at >= expires_at.
 */
final class PaymosWebhookVerifier
{
    public const SIGNATURE_HEADER = PaymosCatalog::WEBHOOK_SIGNATURE_HEADER;
    public const DEFAULT_TOLERANCE_SECONDS = PaymosCatalog::DEFAULT_WEBHOOK_TOLERANCE_SECONDS;
    public const MIN_TOLERANCE_SECONDS = PaymosCatalog::MIN_WEBHOOK_TOLERANCE_SECONDS;
    public const MAX_TOLERANCE_SECONDS = PaymosCatalog::MAX_WEBHOOK_TOLERANCE_SECONDS;
    public const MAX_HEADER_BYTES = 8192;
    public const MAX_BODY_BYTES = PaymosCatalog::MAX_WEBHOOK_BODY_BYTES;
    public const MAX_SIGNATURES = 16;
    public const MAX_SECRETS = 8;
    public const MAX_JSON_DEPTH = 32;
    public const MAX_JSON_NUMBER_CHARS = 64;
    public const MAX_JSON_EXPONENT = 10000;
    public const MAX_PARAM_RECURSION_DEPTH = 8;
    public const WWW_AUTHENTICATE = 'HMAC-SHA256 realm="paymos-webhook"';

    private const VISIBLE_ASCII_ONLY_RE = '/\A[\x21-\x7E]+\z/';
    private const CANONICAL_POSITIVE_INT_RE = '/\A[1-9][0-9]*\z/';
    private const LOWER_HEX_64_RE = '/\A[0-9a-f]{64}\z/';
    private const RFC9110_HEADER_NAME_RE = '/\A[A-Za-z0-9!#$%&\'*+\-.^_`|~]{1,256}\z/';
    private const HEADER_VALUE_FORBIDDEN_RE = '/[\x00-\x08\x0A-\x1F\x7F]/';
    private const ASCII_OWS = " \t";
    private const DUMMY_TIMING_KEY = 'paymos-flight-constant-work-pad';

    /** @var list<string> */
    public const METHOD_OVERRIDE_HEADERS = [
        'x-http-method-override',
        'x-method-override',
        'x-http-method',
        'x-original-method',
    ];

    /**
     * Monetary and rate fields that MUST be decimal strings (never JSON int|float) on the wire.
     *
     * @var array<string, true>
     */
    private const MONETARY_STRING_FIELDS = [
        'amount'          => true,
        'expected'        => true,
        'paid'            => true,
        'remaining'       => true,
        'fee'             => true,
        'net'             => true,
        'gross'           => true,
        'minimum_deposit' => true,
        'unit_amount'     => true,
        'exchange_rate'   => true,
    ];

    /**
     * Fee percentage fields that MUST be finite JSON numbers (0..100, never strings or booleans) when present.
     *
     * @var array<string, true>
     */
    private const NUMERIC_FEE_PERCENT_FIELDS = [
        'applied_fee_percent'  => true,
        'customer_fee_percent' => true,
    ];

    /**
     * Hosted Checkout URL fields validated strictly against PaymosCatalog::validateHostedCheckoutUrl().
     *
     * @var array<string, true>
     */
    private const CHECKOUT_URL_FIELDS = [
        'payment_url'         => true,
        'hosted_checkout_url' => true,
        'checkout_url'        => true,
    ];

    /**
     * Return lowercase non-canonical signature header names that MUST always be rejected (HTTP 400).
     *
     * @return list<string>
     */
    public static function forbiddenSignatureAliases(): array
    {
        $vendor = 'paymos';

        return [
            'x-' . $vendor . '-signature',
            'x-' . $vendor . '-webhook',
            'x-' . $vendor . '-webhook-signature',
            $vendor . '-signature',
            $vendor . '-webhook-signature',
            'webhook-signature',
            'webhook-signatures',
            'x-webhook-signatures',
            'x-webhook-signature-256',
            'x-webhook-timestamp',
            'x-signature',
            'x-signature-256',
            'x-hub-signature',
            'x-hub-signature-256',
        ];
    }

    public static function isValidRfc9110HeaderName(mixed $name): bool
    {
        return is_string($name) && preg_match(self::RFC9110_HEADER_NAME_RE, $name) === 1;
    }

    /**
     * O(N) detector for comma-joined duplicate X-Webhook-Signature values (>= 2 "t=" entries).
     */
    public static function hasCommaJoinedDuplicateSignature(string $value): bool
    {
        if (!str_contains($value, ',')) {
            return false;
        }
        $tCount = 0;
        foreach (explode(',', $value) as $part) {
            if (str_starts_with(ltrim($part, self::ASCII_OWS), 't=')) {
                $tCount++;
                if ($tCount >= 2) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * Compute a lowercase 64-char hex HMAC-SHA256 webhook signature over "{t}.{rawBody}".
     *
     * @throws InvalidArgumentException
     */
    public static function signPayload(string $secret, int $timestamp, string $rawBody): string
    {
        $cleanSecret = PaymosRedactor::validateWebhookSecret($secret);
        if ($timestamp <= 0 || $timestamp > PaymosCatalog::MAX_UNIX_TIMESTAMP) {
            throw new InvalidArgumentException(
                'Webhook timestamp must be between 1 and ' . PaymosCatalog::MAX_UNIX_TIMESTAMP . '.'
            );
        }
        if (preg_match('//u', $rawBody) !== 1) {
            throw new InvalidArgumentException('Webhook raw body must be valid UTF-8.');
        }

        return hash_hmac('sha256', $timestamp . '.' . $rawBody, $cleanSecret);
    }

    /**
     * Build a canonical X-Webhook-Signature header ("t={unix},v1={hex}[,v1={hex}]").
     *
     * @throws InvalidArgumentException
     */
    public static function buildSignatureHeader(
        string $secret,
        int $timestamp,
        string $rawBody,
        ?string $previousSecret = null
    ): string {
        $parts = [
            't=' . $timestamp,
            'v1=' . self::signPayload($secret, $timestamp, $rawBody),
        ];
        if ($previousSecret !== null && $previousSecret !== '') {
            $parts[] = 'v1=' . self::signPayload($previousSecret, $timestamp, $rawBody);
        }

        return implode(',', $parts);
    }

    /**
     * Strictly parse X-Webhook-Signature: t={unix},v1={64-lower-hex}[,v1=...].
     *
     * @return array{timestamp:int, timestamp_str:string, signatures:list<string>}|null
     */
    public static function parseSignatureHeader(?string $header): ?array
    {
        if (
            $header === null
            || $header === ''
            || strlen($header) > self::MAX_HEADER_BYTES
            || preg_match(self::VISIBLE_ASCII_ONLY_RE, $header) !== 1
        ) {
            return null;
        }

        $timestamp = null;
        $timestampStr = '';
        $timestampCount = 0;
        $signatures = [];

        foreach (explode(',', $header) as $part) {
            if ($part === '' || !str_contains($part, '=')) {
                return null;
            }
            [$key, $value] = explode('=', $part, 2);
            if ($key === '' || $value === '' || str_contains($value, '=')) {
                return null;
            }

            if ($key === 't') {
                $timestampCount++;
                if (
                    $timestampCount > 1
                    || preg_match(self::CANONICAL_POSITIVE_INT_RE, $value) !== 1
                    || strlen($value) > 12
                ) {
                    return null;
                }
                $parsedTs = filter_var($value, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
                if (!is_int($parsedTs) || $parsedTs > PaymosCatalog::MAX_UNIX_TIMESTAMP) {
                    return null;
                }
                $timestamp = $parsedTs;
                $timestampStr = $value;
            } elseif ($key === 'v1') {
                if (preg_match(self::LOWER_HEX_64_RE, $value) !== 1 || count($signatures) >= self::MAX_SIGNATURES) {
                    return null;
                }
                $signatures[] = $value;
            } else {
                return null;
            }
        }

        if ($timestamp === null || $timestampCount !== 1 || $signatures === []) {
            return null;
        }

        return [
            'timestamp'     => $timestamp,
            'timestamp_str' => $timestampStr,
            'signatures'    => $signatures,
        ];
    }

    /**
     * Return true if a query or form parameter key decodes (within 6 percent-decode passes,
     * failing closed if a %-bearing key exceeds 6 passes) to "_method" (case-insensitive).
     */
    public static function isMethodOverrideKey(mixed $key): bool
    {
        if (!is_string($key) || $key === '') {
            return false;
        }
        $candidates = [$key];
        if (str_contains($key, '+')) {
            $candidates[] = str_replace('+', ' ', $key);
        }

        foreach ($candidates as $candidate) {
            if (strtolower(trim($candidate)) === '_method') {
                return true;
            }
            if (!str_contains($candidate, '%')) {
                continue;
            }
            $current = $candidate;
            for ($pass = 0; $pass < PaymosRedactor::MAX_DECODE_PASSES; $pass++) {
                $next = rawurldecode($current);
                if ($next === $current) {
                    break;
                }
                $current = $next;
                if (strtolower(trim($current)) === '_method') {
                    return true;
                }
            }
            if (str_contains($current, '%') && rawurldecode($current) !== $current) {
                return true;
            }
        }

        return false;
    }

    /**
     * Inspect a raw HTTP QUERY_STRING splitting on BOTH '&' and ';' and checking every key
     * with multi-pass percent decoding for "_method".
     */
    public static function containsMethodOverrideInRawQuery(?string $rawQuery): bool
    {
        if ($rawQuery === null || $rawQuery === '') {
            return false;
        }
        $trimmed = ltrim($rawQuery, '?');
        if ($trimmed === '') {
            return false;
        }
        $segments = preg_split('/[&;]/', $trimmed);
        if (!is_array($segments)) {
            return true;
        }
        foreach ($segments as $segment) {
            if ($segment === '') {
                continue;
            }
            $eqPos = strpos($segment, '=');
            $rawKey = $eqPos !== false ? substr($segment, 0, $eqPos) : $segment;
            if (self::isMethodOverrideKey($rawKey)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Inspect parsed query/form parameters recursively (depth <= 8) for "_method".
     *
     * @param array<int|string, mixed> $params
     */
    public static function containsMethodOverrideInParams(array $params, int $depth = 0): bool
    {
        if ($depth >= self::MAX_PARAM_RECURSION_DEPTH) {
            return true;
        }
        foreach ($params as $key => $value) {
            if (is_string($key)) {
                if (self::isMethodOverrideKey($key)) {
                    return true;
                }
                if (str_contains($key, ';') && self::containsMethodOverrideInRawQuery($key)) {
                    return true;
                }
            }
            if (is_string($value) && str_contains($value, ';')) {
                $subParts = explode(';', $value);
                array_shift($subParts);
                foreach ($subParts as $sub) {
                    $eqPos = strpos($sub, '=');
                    $subKey = $eqPos !== false ? substr($sub, 0, $eqPos) : $sub;
                    if (self::isMethodOverrideKey($subKey)) {
                        return true;
                    }
                }
            } elseif (is_array($value)) {
                if (self::containsMethodOverrideInParams($value, $depth + 1)) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * Perform pre-body HTTP framing checks (405 method/override, 400 malformed headers / CL+TE /
     * bad TE / bad CL, 413 declared Content-Length > $maxBodyBytes) BEFORE streaming the body.
     *
     * @param array<int|string, mixed> $headers
     * @param array<int|string, mixed> $queryParams
     * @throws WebhookVerificationException
     */
    public static function validateHttpRequestPreBody(
        string $method,
        array $headers,
        array $queryParams = [],
        ?string $rawQueryString = null,
        int $maxBodyBytes = self::MAX_BODY_BYTES
    ): void {
        if ($maxBodyBytes < 1) {
            throw new WebhookVerificationException(self::problemForFailure(400, 'invalid_payload'), 'invalid_max_body_bytes');
        }
        if (strtoupper(trim($method)) !== 'POST') {
            throw new WebhookVerificationException(self::problemForFailure(405), 'method_not_allowed');
        }
        if (
            self::containsMethodOverrideInRawQuery($rawQueryString)
            || self::containsMethodOverrideInParams($queryParams)
        ) {
            throw new WebhookVerificationException(self::problemForFailure(405), 'method_override_forbidden');
        }

        $pairs = self::normalizeHeaderPairs($headers);
        if ($pairs === null) {
            throw new WebhookVerificationException(self::problemForFailure(400, 'invalid_header'), 'invalid_header_name');
        }

        $overrideSet = array_flip(self::METHOD_OVERRIDE_HEADERS);
        $clValues = [];
        $teValues = [];

        foreach ($pairs as [$name, $value]) {
            if (!self::isValidRfc9110HeaderName($name)) {
                throw new WebhookVerificationException(self::problemForFailure(400, 'invalid_header'), 'invalid_header_name');
            }
            if (
                preg_match('//u', $value) !== 1
                || preg_match(self::HEADER_VALUE_FORBIDDEN_RE, $value) === 1
                || preg_match('/[\x{0080}-\x{009F}\x{2028}\x{2029}]/u', $value) === 1
            ) {
                throw new WebhookVerificationException(self::problemForFailure(400, 'invalid_header'), 'invalid_header_value');
            }
            $lower = strtolower($name);
            if (isset($overrideSet[$lower])) {
                throw new WebhookVerificationException(self::problemForFailure(405), 'method_override_forbidden');
            }
            if ($lower === 'content-length') {
                $clValues[] = $value;
            } elseif ($lower === 'transfer-encoding') {
                $teValues[] = $value;
            }
        }

        if ($clValues !== [] && $teValues !== []) {
            throw new WebhookVerificationException(self::problemForFailure(400, 'invalid_content_length'), 'cl_and_te_conflict');
        }
        if ($teValues !== []) {
            self::validateTransferEncodingValues($teValues);
        }
        if ($clValues !== []) {
            self::validateContentLengthValues($clValues, $maxBodyBytes, null);
        }
    }

    /**
     * Validate full HTTP request framing, method, body cap (413 strictly BEFORE 415),
     * Content-Type (application/json), Content-Encoding (identity), Transfer-Encoding / Content-Length,
     * forbidden aliases, and duplicate X-Webhook-Signature headers.
     *
     * @param array<int|string, mixed> $headers
     * @param array<int|string, mixed> $queryParams
     * @throws WebhookVerificationException
     */
    public static function validateHttpRequestAndExtractSignature(
        string $method,
        array $headers,
        string $rawBody,
        array $queryParams = [],
        int $maxBodyBytes = self::MAX_BODY_BYTES,
        ?string $rawQueryString = null,
        bool $requireJsonContentType = true
    ): string {
        if ($maxBodyBytes < 1) {
            throw new WebhookVerificationException(self::problemForFailure(400, 'invalid_payload'), 'invalid_max_body_bytes');
        }

        // 1. Strict POST-only & reject method override headers and _method parameters -> 405 + Allow: POST
        if (strtoupper(trim($method)) !== 'POST') {
            throw new WebhookVerificationException(self::problemForFailure(405), 'method_not_allowed');
        }
        if (
            self::containsMethodOverrideInRawQuery($rawQueryString)
            || self::containsMethodOverrideInParams($queryParams)
        ) {
            throw new WebhookVerificationException(self::problemForFailure(405), 'method_override_forbidden');
        }

        $pairs = self::normalizeHeaderPairs($headers);
        if ($pairs === null) {
            throw new WebhookVerificationException(self::problemForFailure(400, 'invalid_header'), 'invalid_header_name');
        }

        $forbiddenAliases = array_flip(self::forbiddenSignatureAliases());
        $overrideSet = array_flip(self::METHOD_OVERRIDE_HEADERS);
        $clValues = [];
        $teValues = [];
        $ceValues = [];
        $ctValues = [];
        $sigValues = [];
        $hasForbiddenAlias = false;

        foreach ($pairs as [$name, $value]) {
            if (!self::isValidRfc9110HeaderName($name)) {
                throw new WebhookVerificationException(self::problemForFailure(400, 'invalid_header'), 'invalid_header_name');
            }
            if (
                preg_match('//u', $value) !== 1
                || preg_match(self::HEADER_VALUE_FORBIDDEN_RE, $value) === 1
                || preg_match('/[\x{0080}-\x{009F}\x{2028}\x{2029}]/u', $value) === 1
            ) {
                throw new WebhookVerificationException(self::problemForFailure(400, 'invalid_header'), 'invalid_header_value');
            }

            $lower = strtolower($name);
            if (isset($overrideSet[$lower])) {
                throw new WebhookVerificationException(self::problemForFailure(405), 'method_override_forbidden');
            }
            if ($lower === 'content-length') {
                $clValues[] = $value;
            } elseif ($lower === 'transfer-encoding') {
                $teValues[] = $value;
            } elseif ($lower === 'content-encoding') {
                $ceValues[] = $value;
            } elseif ($lower === 'content-type') {
                $ctValues[] = $value;
            } elseif (isset($forbiddenAliases[$lower])) {
                $hasForbiddenAlias = true;
            } elseif ($lower === 'x-webhook-signature') {
                $sigValues[] = $value;
            }
        }

        // 2. Enforce 1 MiB body size cap (413) STRICTLY BEFORE Content-Type / Content-Encoding (415)
        if (strlen($rawBody) > $maxBodyBytes) {
            throw new WebhookVerificationException(self::problemForFailure(413), 'payload_too_large');
        }

        // 3. Validate RFC 9112 framing (CL+TE, bad TE, bad CL, CL > maxBodyBytes -> 413)
        if ($clValues !== [] && $teValues !== []) {
            throw new WebhookVerificationException(self::problemForFailure(400, 'invalid_content_length'), 'cl_and_te_conflict');
        }
        if ($teValues !== []) {
            self::validateTransferEncodingValues($teValues);
        }
        if ($clValues !== []) {
            self::validateContentLengthValues($clValues, $maxBodyBytes, strlen($rawBody));
        }

        // 4. Reject non-identity Content-Encoding and non-application/json Content-Type (415)
        if ($ceValues !== []) {
            self::validateContentEncodingValues($ceValues);
        }
        if ($requireJsonContentType) {
            self::validateContentTypeValues($ctValues);
        } elseif ($ctValues !== []) {
            self::validateContentTypeValues($ctValues);
        }

        // 5. Reject forbidden signature header aliases and duplicate X-Webhook-Signature (400)
        if ($hasForbiddenAlias) {
            throw new WebhookVerificationException(
                self::problemForFailure(400, 'unsupported_signature_header'),
                'forbidden_header_alias'
            );
        }
        if (count($sigValues) > 1) {
            throw new WebhookVerificationException(
                self::problemForFailure(400, 'duplicate_signature_header'),
                'duplicate_signature_header'
            );
        }
        foreach ($sigValues as $sv) {
            if (self::hasCommaJoinedDuplicateSignature($sv)) {
                throw new WebhookVerificationException(
                    self::problemForFailure(400, 'duplicate_signature_header'),
                    'duplicate_signature_header'
                );
            }
        }

        if ($sigValues === []) {
            throw new WebhookVerificationException(self::problemForFailure(401), 'missing_signature');
        }

        return $sigValues[0];
    }

    /**
     * Strictly validate Content-Type as a single application/json media type (optional charset=utf-8).
     *
     * @param list<string> $values
     * @throws WebhookVerificationException (415)
     */
    public static function validateContentTypeValues(array $values): void
    {
        if (count($values) !== 1) {
            throw new WebhookVerificationException(self::problemForFailure(415), 'unsupported_media_type');
        }
        $rawCt = $values[0];
        if (
            $rawCt === ''
            || preg_match('/\A[\x00-\x7F]+\z/', $rawCt) !== 1
            || str_contains($rawCt, ',')
        ) {
            throw new WebhookVerificationException(self::problemForFailure(415), 'unsupported_media_type');
        }

        $segments = explode(';', $rawCt);
        $essence = strtolower(trim($segments[0], self::ASCII_OWS));
        if ($essence !== 'application/json') {
            throw new WebhookVerificationException(self::problemForFailure(415), 'unsupported_media_type');
        }

        $seenParams = [];
        for ($i = 1, $n = count($segments); $i < $n; $i++) {
            $param = trim($segments[$i], self::ASCII_OWS);
            if ($param === '' || !str_contains($param, '=')) {
                throw new WebhookVerificationException(self::problemForFailure(415), 'unsupported_media_type');
            }
            [$pName, $pVal] = explode('=', $param, 2);
            $pNameLower = strtolower(trim($pName, self::ASCII_OWS));
            $pValTrimmed = trim($pVal, self::ASCII_OWS);
            if ($pNameLower === '' || $pValTrimmed === '' || isset($seenParams[$pNameLower])) {
                throw new WebhookVerificationException(self::problemForFailure(415), 'unsupported_media_type');
            }
            $seenParams[$pNameLower] = true;
            if ($pNameLower === 'charset') {
                $unquoted = (strlen($pValTrimmed) >= 2 && $pValTrimmed[0] === '"' && $pValTrimmed[-1] === '"')
                    ? substr($pValTrimmed, 1, -1)
                    : $pValTrimmed;
                if (strtolower($unquoted) !== 'utf-8') {
                    throw new WebhookVerificationException(self::problemForFailure(415), 'unsupported_charset');
                }
            }
        }
    }

    /**
     * Strictly allow ONLY a single "identity" Content-Encoding token (ASCII OWS only).
     *
     * @param list<string> $values
     * @throws WebhookVerificationException (415)
     */
    public static function validateContentEncodingValues(array $values): void
    {
        $tokens = [];
        foreach ($values as $rawCe) {
            if ($rawCe === '') {
                throw new WebhookVerificationException(self::problemForFailure(415), 'unsupported_content_encoding');
            }
            foreach (explode(',', $rawCe) as $part) {
                $tok = trim($part, self::ASCII_OWS);
                if (
                    $tok === ''
                    || preg_match('/\A[\x00-\x7F]+\z/', $tok) !== 1
                    || strtolower($tok) !== 'identity'
                ) {
                    throw new WebhookVerificationException(self::problemForFailure(415), 'unsupported_content_encoding');
                }
                $tokens[] = 'identity';
            }
        }
        if (count($tokens) !== 1) {
            throw new WebhookVerificationException(self::problemForFailure(415), 'unsupported_content_encoding');
        }
    }

    /**
     * Strictly allow ONLY a single "chunked" Transfer-Encoding token (ASCII OWS only).
     *
     * @param list<string> $values
     * @throws WebhookVerificationException (400)
     */
    public static function validateTransferEncodingValues(array $values): void
    {
        $tokens = [];
        foreach ($values as $rawTe) {
            if ($rawTe === '') {
                throw new WebhookVerificationException(self::problemForFailure(400, 'invalid_transfer_encoding'), 'invalid_transfer_encoding');
            }
            foreach (explode(',', $rawTe) as $part) {
                $tok = trim($part, self::ASCII_OWS);
                if (
                    $tok === ''
                    || preg_match('/\A[\x00-\x7F]+\z/', $tok) !== 1
                    || strtolower($tok) !== 'chunked'
                ) {
                    throw new WebhookVerificationException(
                        self::problemForFailure(400, 'invalid_transfer_encoding'),
                        'invalid_transfer_encoding'
                    );
                }
                $tokens[] = 'chunked';
            }
        }
        if (count($tokens) !== 1) {
            throw new WebhookVerificationException(
                self::problemForFailure(400, 'invalid_transfer_encoding'),
                'invalid_transfer_encoding'
            );
        }
    }

    /**
     * Verify full HTTP webhook delivery (framing -> signature -> envelope -> optional environment check).
     *
     * @param array<int|string, mixed> $headers
     * @param string|list<string>|null $secret
     * @param array<int|string, mixed> $queryParams
     * @return array{
     *   event:array<string, mixed>,
     *   verification:array{
     *     valid:bool,
     *     reason:?string,
     *     timestamp:?int,
     *     matched_index:?int,
     *     matched_secret_index:?int,
     *     signature_count:int,
     *     skew_seconds:?int
     *   },
     *   signature_header:string
     * }
     * @throws WebhookVerificationException
     */
    public static function verifyHttpRequest(
        string $method,
        array $headers,
        string $rawBody,
        string|array|null $secret,
        ?string $previousSecret = null,
        int $toleranceSeconds = self::DEFAULT_TOLERANCE_SECONDS,
        ?int $nowSeconds = null,
        array $queryParams = [],
        bool $requireKnownEventType = false,
        int $maxBodyBytes = self::MAX_BODY_BYTES,
        ?string $rawQueryString = null,
        ?string $expectedEnvironment = null,
        bool $requireJsonContentType = true
    ): array {
        $sigHeader = self::validateHttpRequestAndExtractSignature(
            $method,
            $headers,
            $rawBody,
            $queryParams,
            $maxBodyBytes,
            $rawQueryString,
            $requireJsonContentType
        );

        $verification = self::verifyDetailed(
            $rawBody,
            $sigHeader,
            $secret,
            $previousSecret,
            $toleranceSeconds,
            $nowSeconds,
            $maxBodyBytes
        );

        if (!$verification['valid']) {
            throw new WebhookVerificationException(
                self::problemForFailure(401),
                $verification['reason'] ?? 'invalid_signature'
            );
        }

        $event = self::decodeAndValidateEnvelope($rawBody, $requireKnownEventType, $expectedEnvironment);

        return [
            'event'            => $event,
            'verification'     => $verification,
            'signature_header' => $sigHeader,
        ];
    }

    /**
     * Verify X-Webhook-Signature in constant time across ALL (secret, v1) pairs with zero early exit.
     *
     * Fails closed whenever primary $secret is empty/null/invalid EVEN IF $previousSecret is set.
     *
     * @param string|list<string>|null $secret
     * @return array{
     *   valid:bool,
     *   reason:?string,
     *   timestamp:?int,
     *   matched_index:?int,
     *   matched_secret_index:?int,
     *   signature_count:int,
     *   skew_seconds:?int
     * }
     */
    public static function verifyDetailed(
        string $rawBody,
        ?string $signatureHeader,
        string|array|null $secret,
        ?string $previousSecret = null,
        int $toleranceSeconds = self::DEFAULT_TOLERANCE_SECONDS,
        ?int $nowSeconds = null,
        int $maxBodyBytes = self::MAX_BODY_BYTES
    ): array {
        $fail = static fn(
            string $reason,
            ?int $ts = null,
            int $sigCount = 0,
            ?int $skew = null
        ): array => [
            'valid'                => false,
            'reason'               => $reason,
            'timestamp'            => $ts,
            'matched_index'        => null,
            'matched_secret_index' => null,
            'signature_count'      => $sigCount,
            'skew_seconds'         => $skew,
        ];

        if ($maxBodyBytes < 1) {
            return $fail('invalid_max_body_bytes');
        }
        if (strlen($rawBody) > $maxBodyBytes) {
            return $fail('payload_too_large');
        }
        if (preg_match('//u', $rawBody) !== 1) {
            return $fail('invalid_body');
        }
        if ($toleranceSeconds < self::MIN_TOLERANCE_SECONDS || $toleranceSeconds > self::MAX_TOLERANCE_SECONDS) {
            return $fail('invalid_tolerance');
        }

        $current = $nowSeconds ?? time();
        if ($current <= 0 || $current > PaymosCatalog::MAX_UNIX_TIMESTAMP) {
            return $fail('invalid_timestamp');
        }

        $parsed = self::parseSignatureHeader($signatureHeader);
        if ($parsed === null) {
            return $fail($signatureHeader === null || $signatureHeader === '' ? 'missing_signature' : 'malformed_header');
        }

        $secrets = self::normalizeSecrets($secret, $previousSecret);
        $hasConfiguredSecrets = ($secrets !== null && $secrets !== []);
        $evalSecrets = $hasConfiguredSecrets ? $secrets : [self::DUMMY_TIMING_KEY];

        $timestamp = $parsed['timestamp'];
        $signatures = $parsed['signatures'];
        $sigCount = count($signatures);
        $skew = abs($current - $timestamp);
        $withinWindow = ($skew <= $toleranceSeconds);

        $signedPayload = $parsed['timestamp_str'] . '.' . $rawBody;
        $expectedDigests = [];
        foreach ($evalSecrets as $activeSecret) {
            $expectedDigests[] = hash_hmac('sha256', $signedPayload, $activeSecret, true);
        }

        $candidateDigests = [];
        foreach ($signatures as $sigHex) {
            $bin = hex2bin($sigHex);
            $candidateDigests[] = is_string($bin) ? $bin : str_repeat("\x00", 32);
        }

        $matched = 0;
        $matchedIndex = null;
        $matchedSecretIndex = null;
        foreach ($expectedDigests as $secretIdx => $expectedBin) {
            foreach ($candidateDigests as $sigIdx => $candidateBin) {
                if (hash_equals($expectedBin, $candidateBin)) {
                    $matched |= 1;
                    if ($matchedIndex === null) {
                        $matchedIndex = $sigIdx;
                        $matchedSecretIndex = $secretIdx;
                    }
                }
            }
        }

        if (!$hasConfiguredSecrets) {
            return $fail('invalid_secret', $timestamp, $sigCount, $skew);
        }
        if (!$withinWindow) {
            return $fail('timestamp_skew', $timestamp, $sigCount, $skew);
        }
        if ($matched === 1 && $matchedIndex !== null) {
            return [
                'valid'                => true,
                'reason'               => null,
                'timestamp'            => $timestamp,
                'matched_index'        => $matchedIndex,
                'matched_secret_index' => $matchedSecretIndex,
                'signature_count'      => $sigCount,
                'skew_seconds'         => $skew,
            ];
        }

        return $fail('signature_mismatch', $timestamp, $sigCount, $skew);
    }

    /**
     * Boolean shorthand for constant-time X-Webhook-Signature verification.
     *
     * @param string|list<string>|null $secret
     */
    public static function verify(
        string $rawBody,
        ?string $signatureHeader,
        string|array|null $secret,
        ?string $previousSecret = null,
        int $toleranceSeconds = self::DEFAULT_TOLERANCE_SECONDS,
        ?int $nowSeconds = null,
        int $maxBodyBytes = self::MAX_BODY_BYTES
    ): bool {
        return self::verifyDetailed(
            $rawBody,
            $signatureHeader,
            $secret,
            $previousSecret,
            $toleranceSeconds,
            $nowSeconds,
            $maxBodyBytes
        )['valid'];
    }

    /**
     * Verify raw X-Webhook-Signature FIRST, then decode and validate the canonical Paymos JSON envelope.
     *
     * @param string|list<string>|null $secret
     * @return array<string, mixed>
     * @throws WebhookVerificationException
     */
    public static function verifyAndDecode(
        string $rawBody,
        ?string $signatureHeader,
        string|array|null $secret,
        ?string $previousSecret = null,
        int $toleranceSeconds = self::DEFAULT_TOLERANCE_SECONDS,
        ?int $nowSeconds = null,
        bool $requireKnownEventType = false,
        int $maxBodyBytes = self::MAX_BODY_BYTES,
        ?string $expectedEnvironment = null
    ): array {
        if ($maxBodyBytes < 1) {
            throw new WebhookVerificationException(self::problemForFailure(400), 'invalid_max_body_bytes');
        }
        if (strlen($rawBody) > $maxBodyBytes) {
            throw new WebhookVerificationException(self::problemForFailure(413), 'payload_too_large');
        }

        $verification = self::verifyDetailed(
            $rawBody,
            $signatureHeader,
            $secret,
            $previousSecret,
            $toleranceSeconds,
            $nowSeconds,
            $maxBodyBytes
        );
        if (!$verification['valid']) {
            throw new WebhookVerificationException(
                self::problemForFailure(401),
                $verification['reason'] ?? 'invalid_signature'
            );
        }

        return self::decodeAndValidateEnvelope($rawBody, $requireKnownEventType, $expectedEnvironment);
    }

    /**
     * Strict RFC 8259 JSON parser rejecting duplicate keys, excess nesting depth,
     * oversized numeric tokens/exponents, lone UTF-16 surrogates, and embedded NUL bytes.
     *
     * @return array{value:mixed, is_object:bool, raw_object:mixed}
     * @throws RuntimeException
     */
    public static function strictJsonDecode(
        string $json,
        int $maxDepth = self::MAX_JSON_DEPTH,
        int $maxNumberChars = self::MAX_JSON_NUMBER_CHARS,
        int $maxExponent = self::MAX_JSON_EXPONENT
    ): array {
        if ($maxDepth < 1 || $maxNumberChars < 1 || $maxExponent < 0) {
            throw new RuntimeException('Invalid JSON parser limits.');
        }
        if (trim($json) === '' || str_contains($json, "\x00") || preg_match('//u', $json) !== 1) {
            throw new RuntimeException('JSON payload must be non-empty valid UTF-8 without NUL bytes.');
        }
        if (PaymosRedactor::containsRawLoneJsonSurrogate($json)) {
            throw new RuntimeException('JSON payload must not contain lone UTF-16 surrogates.');
        }

        self::scanStrictJsonTokens($json, $maxDepth, $maxNumberChars, $maxExponent);

        try {
            $rawObj = json_decode($json, false, $maxDepth + 1, JSON_THROW_ON_ERROR);
            $decoded = json_decode($json, true, $maxDepth + 1, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            throw new RuntimeException('Payload is not valid RFC 8259 JSON.');
        }

        if (self::decodedContainsNul($decoded)) {
            throw new RuntimeException('JSON payload must not contain embedded NUL bytes.');
        }

        return [
            'value'      => $decoded,
            'is_object'  => $rawObj instanceof \stdClass,
            'raw_object' => $rawObj,
        ];
    }

    /**
     * Strictly decode verified raw UTF-8 webhook bytes and validate the canonical Paymos envelope.
     *
     * @return array<string, mixed>
     * @throws WebhookVerificationException
     */
    public static function decodeAndValidateEnvelope(
        string $rawBody,
        bool $requireKnownEventType = false,
        ?string $expectedEnvironment = null
    ): array {
        if ($expectedEnvironment !== null && $expectedEnvironment !== 'live' && $expectedEnvironment !== 'sandbox') {
            throw new WebhookVerificationException(self::problemForFailure(400), 'invalid_expected_environment');
        }

        try {
            $parsed = self::strictJsonDecode($rawBody, self::MAX_JSON_DEPTH);
        } catch (RuntimeException) {
            throw new WebhookVerificationException(self::problemForFailure(400), 'invalid_json');
        }

        if (!$parsed['is_object'] || !is_array($parsed['value'])) {
            throw new WebhookVerificationException(self::problemForFailure(400), 'invalid_payload');
        }

        $decoded = $parsed['value'];
        $rawObj = $parsed['raw_object'];

        $eventId = $decoded['event_id'] ?? null;
        if (
            !is_string($eventId)
            || $eventId === ''
            || $eventId !== trim($eventId)
            || PaymosRedactor::hasOuterWhitespace($eventId)
            || PaymosRedactor::utf8Length($eventId) > 256
            || PaymosRedactor::containsControlChar($eventId)
            || PaymosRedactor::containsFormatChar($eventId)
        ) {
            throw new WebhookVerificationException(self::problemForFailure(400), 'invalid_event_id');
        }

        $eventType = $decoded['event_type'] ?? null;
        if (
            !is_string($eventType)
            || $eventType === ''
            || $eventType !== trim($eventType)
            || PaymosRedactor::hasOuterWhitespace($eventType)
            || PaymosRedactor::utf8Length($eventType) > 256
            || PaymosRedactor::containsControlChar($eventType)
            || PaymosRedactor::containsFormatChar($eventType)
        ) {
            throw new WebhookVerificationException(self::problemForFailure(400), 'invalid_event_type');
        }
        if ($requireKnownEventType && !PaymosCatalog::isWebhookEvent($eventType)) {
            throw new WebhookVerificationException(self::problemForFailure(400), 'unsupported_event_type');
        }

        $version = $decoded['version'] ?? null;
        if (!is_int($version) || $version < 1) {
            throw new WebhookVerificationException(self::problemForFailure(400), 'invalid_version');
        }

        $occurredAt = $decoded['occurred_at'] ?? null;
        if (!is_int($occurredAt) || $occurredAt <= 0 || $occurredAt > PaymosCatalog::MAX_UNIX_TIMESTAMP) {
            throw new WebhookVerificationException(self::problemForFailure(400), 'invalid_occurred_at');
        }

        if (
            !$rawObj instanceof \stdClass
            || !property_exists($rawObj, 'data')
            || !$rawObj->data instanceof \stdClass
            || !is_array($decoded['data'])
        ) {
            throw new WebhookVerificationException(self::problemForFailure(400), 'invalid_data');
        }

        $data = $decoded['data'];
        if (array_key_exists('is_test', $data) && !is_bool($data['is_test'])) {
            throw new WebhookVerificationException(self::problemForFailure(400), 'invalid_is_test');
        }
        if ($expectedEnvironment !== null) {
            if (!array_key_exists('is_test', $data) || !is_bool($data['is_test'])) {
                throw new WebhookVerificationException(
                    self::problemForFailure(400, 'environment_mismatch'),
                    'environment_mismatch'
                );
            }
            $expectSandbox = ($expectedEnvironment === 'sandbox');
            if ($data['is_test'] !== $expectSandbox) {
                throw new WebhookVerificationException(
                    self::problemForFailure(400, 'environment_mismatch'),
                    'environment_mismatch'
                );
            }
        }

        self::assertStringMonetaryFields($data, 0);
        self::assertNumericFeePercentFields($data, 0);
        self::assertPaidLateInvariants($eventType, $data);
        self::assertCheckoutUrlFields($eventType, $data);

        return $decoded;
    }

    /**
     * Recursively reject non-string non-null values in monetary decimal-string fields.
     *
     * @throws WebhookVerificationException
     */
    public static function assertStringMonetaryFields(mixed $node, int $depth = 0): void
    {
        if ($depth > self::MAX_JSON_DEPTH) {
            throw new WebhookVerificationException(self::problemForFailure(400), 'invalid_payload');
        }
        if (!is_array($node)) {
            return;
        }
        foreach ($node as $key => $val) {
            if (
                is_string($key)
                && isset(self::MONETARY_STRING_FIELDS[$key])
                && $val !== null
                && !is_string($val)
            ) {
                throw new WebhookVerificationException(self::problemForFailure(400), 'invalid_payload');
            }
            if (is_array($val)) {
                self::assertStringMonetaryFields($val, $depth + 1);
            }
        }
    }

    /**
     * Recursively verify that applied_fee_percent and customer_fee_percent are finite JSON numbers (0..100)
     * whenever present and non-null.
     *
     * @throws WebhookVerificationException
     */
    public static function assertNumericFeePercentFields(mixed $node, int $depth = 0): void
    {
        if ($depth > self::MAX_JSON_DEPTH) {
            throw new WebhookVerificationException(self::problemForFailure(400), 'invalid_payload');
        }
        if (!is_array($node)) {
            return;
        }
        foreach ($node as $key => $val) {
            if (
                is_string($key)
                && isset(self::NUMERIC_FEE_PERCENT_FIELDS[$key])
                && $val !== null
            ) {
                if (
                    (!is_int($val) && !is_float($val))
                    || !is_finite((float) $val)
                    || $val < 0.0
                    || $val > 100.0
                ) {
                    throw new WebhookVerificationException(self::problemForFailure(400), 'invalid_fee_percent');
                }
            }
            if (is_array($val)) {
                self::assertNumericFeePercentFields($val, $depth + 1);
            }
        }
    }

    /**
     * Enforce Paymos invoice.paid_late invariants:
     * - status MUST preserve 'expired' or 'underpaid' (never 'paid' or 'paid_over')
     * - paid_late_at MUST be a positive Unix timestamp
     * - paid_late_at >= expires_at (when expires_at is present) and >= created_at (when present)
     *
     * @param array<string, mixed> $data
     * @throws WebhookVerificationException
     */
    private static function assertPaidLateInvariants(string $eventType, array $data): void
    {
        if ($eventType !== 'invoice.paid_late') {
            return;
        }

        $status = $data['status'] ?? null;
        if (!is_string($status) || ($status !== 'expired' && $status !== 'underpaid')) {
            throw new WebhookVerificationException(self::problemForFailure(400), 'invalid_paid_late_status');
        }

        $paidLateAt = $data['paid_late_at'] ?? null;
        if (!is_int($paidLateAt) || $paidLateAt <= 0 || $paidLateAt > PaymosCatalog::MAX_UNIX_TIMESTAMP) {
            throw new WebhookVerificationException(self::problemForFailure(400), 'invalid_paid_late_at');
        }

        if (array_key_exists('expires_at', $data) && $data['expires_at'] !== null) {
            if (!is_int($data['expires_at']) || $data['expires_at'] <= 0 || $paidLateAt < $data['expires_at']) {
                throw new WebhookVerificationException(self::problemForFailure(400), 'invalid_paid_late_timestamp');
            }
        }

        if (array_key_exists('created_at', $data) && $data['created_at'] !== null) {
            if (!is_int($data['created_at']) || $data['created_at'] <= 0 || $paidLateAt < $data['created_at']) {
                throw new WebhookVerificationException(self::problemForFailure(400), 'invalid_paid_late_timestamp');
            }
        }
    }

    /**
     * Strictly validate Hosted Checkout URL fields (payment_url, hosted_checkout_url, checkout_url)
     * across all webhook payloads:
     * - On invoice.* events: any non-null checkout URL MUST match Paymos Hosted Checkout allowlist
     *   AND bind verbatim to data.invoice_id (validated inv_*).
     * - On non-invoice events: checkout URL fields MUST NOT be present (fail closed).
     *
     * @param array<string, mixed> $data
     * @throws WebhookVerificationException
     */
    private static function assertCheckoutUrlFields(string $eventType, array $data): void
    {
        $isInvoiceEvent = str_starts_with($eventType, 'invoice.');
        $expectedInvoiceId = null;
        if ($isInvoiceEvent && isset($data['invoice_id']) && is_string($data['invoice_id'])) {
            try {
                $expectedInvoiceId = PaymosCatalog::validateInvoiceId($data['invoice_id']);
            } catch (InvalidArgumentException) {
                throw new WebhookVerificationException(self::problemForFailure(400), 'invalid_invoice_id');
            }
        }

        self::scanCheckoutUrlFields($data, $isInvoiceEvent, $expectedInvoiceId, 0);
    }

    /**
     * @throws WebhookVerificationException
     */
    private static function scanCheckoutUrlFields(
        mixed $node,
        bool $isInvoiceEvent,
        ?string $expectedInvoiceId,
        int $depth
    ): void {
        if ($depth > self::MAX_JSON_DEPTH) {
            throw new WebhookVerificationException(self::problemForFailure(400), 'invalid_payload');
        }
        if (!is_array($node)) {
            return;
        }
        foreach ($node as $key => $val) {
            if (is_string($key) && isset(self::CHECKOUT_URL_FIELDS[$key]) && $val !== null) {
                if (!$isInvoiceEvent) {
                    throw new WebhookVerificationException(self::problemForFailure(400), 'unexpected_checkout_url');
                }
                if (!is_string($val) || $expectedInvoiceId === null) {
                    throw new WebhookVerificationException(self::problemForFailure(400), 'invalid_checkout_url');
                }
                try {
                    PaymosCatalog::validateHostedCheckoutUrl($val, $expectedInvoiceId);
                } catch (InvalidArgumentException) {
                    throw new WebhookVerificationException(self::problemForFailure(400), 'invalid_checkout_url');
                }
            }
            if (is_array($val)) {
                self::scanCheckoutUrlFields($val, $isInvoiceEvent, $expectedInvoiceId, $depth + 1);
            }
        }
    }

    public static function problemForFailure(int $status, ?string $code = null): PaymosProblemDetails
    {
        if ($status === 405) {
            return PaymosProblemDetails::create(
                405,
                'method_not_allowed',
                'Only HTTP POST is accepted for Paymos webhooks.',
                'Method Not Allowed',
                ['Allow' => 'POST']
            );
        }
        if ($status === 413) {
            return PaymosProblemDetails::create(
                413,
                'payload_too_large',
                'Webhook payload exceeds the 1 MiB limit.',
                'Payload Too Large'
            );
        }
        if ($status === 415) {
            return PaymosProblemDetails::create(
                415,
                'unsupported_media_type',
                'Webhook requests must use Content-Type: application/json with identity Content-Encoding.',
                'Unsupported Media Type'
            );
        }
        if ($status === 409) {
            return PaymosProblemDetails::create(
                409,
                'duplicate_event',
                'Webhook event has already been processed.',
                'Conflict'
            );
        }
        if ($status === 400) {
            $resolvedCode = $code ?? 'invalid_payload';
            $detail = match ($resolvedCode) {
                'invalid_header'               => 'Webhook request contains invalid HTTP headers.',
                'unsupported_signature_header' => 'Non-canonical webhook signature header is not allowed; send X-Webhook-Signature only.',
                'duplicate_signature_header'   => 'Multiple X-Webhook-Signature headers are not allowed.',
                'invalid_content_length'       => 'Webhook request Content-Length framing is invalid.',
                'invalid_transfer_encoding'    => 'Webhook request Transfer-Encoding framing is invalid.',
                'environment_mismatch'         => 'Webhook event environment does not match configured environment.',
                default                        => 'Webhook payload must be a valid Paymos event JSON object.',
            };

            return PaymosProblemDetails::create(
                400,
                $resolvedCode,
                $detail,
                'Bad Request'
            );
        }

        return PaymosProblemDetails::create(
            401,
            'invalid_signature',
            'Webhook signature verification failed.',
            'Unauthorized',
            ['WWW-Authenticate' => self::WWW_AUTHENTICATE]
        );
    }

    /**
     * @param list<string> $values
     * @throws WebhookVerificationException (400 or 413)
     */
    private static function validateContentLengthValues(
        array $values,
        int $maxBodyBytes,
        ?int $actualBodyBytes = null
    ): void {
        if (count($values) !== 1) {
            throw new WebhookVerificationException(
                self::problemForFailure(400, 'invalid_content_length'),
                'duplicate_content_length'
            );
        }
        $rawCl = $values[0];
        if (str_contains($rawCl, ',') || PaymosRedactor::containsControlChar($rawCl)) {
            throw new WebhookVerificationException(
                self::problemForFailure(400, 'invalid_content_length'),
                'invalid_content_length'
            );
        }
        $trimmed = trim($rawCl, self::ASCII_OWS);
        if (preg_match('/\A(?:0|[1-9][0-9]*)\z/', $trimmed) !== 1) {
            throw new WebhookVerificationException(
                self::problemForFailure(400, 'invalid_content_length'),
                'invalid_content_length'
            );
        }
        $parsed = filter_var($trimmed, FILTER_VALIDATE_INT, ['options' => ['min_range' => 0]]);
        if (!is_int($parsed) || $parsed > $maxBodyBytes) {
            throw new WebhookVerificationException(self::problemForFailure(413), 'payload_too_large');
        }
        if ($actualBodyBytes !== null && $parsed !== $actualBodyBytes) {
            throw new WebhookVerificationException(
                self::problemForFailure(400, 'invalid_content_length'),
                'content_length_mismatch'
            );
        }
    }

    /**
     * Normalize header maps (string => string | list<string>) or pair lists ([[name, val], ...])
     * into flat [name, value] string tuples. Returns null on structurally invalid entries.
     *
     * @param array<int|string, mixed> $headers
     * @return list<array{0:string, 1:string}>|null
     */
    private static function normalizeHeaderPairs(array $headers): ?array
    {
        $pairs = [];
        foreach ($headers as $key => $val) {
            if (is_int($key)) {
                if (!is_array($val) || count($val) !== 2 || !isset($val[0], $val[1]) || !is_string($val[0]) || !is_string($val[1])) {
                    return null;
                }
                $pairs[] = [$val[0], $val[1]];
                continue;
            }
            if (!is_string($key)) {
                return null;
            }
            if (is_string($val)) {
                $pairs[] = [$key, $val];
            } elseif (is_int($val)) {
                $pairs[] = [$key, (string) $val];
            } elseif (is_array($val)) {
                if ($val === []) {
                    $pairs[] = [$key, ''];
                } else {
                    foreach ($val as $item) {
                        if (!is_string($item) && !is_int($item)) {
                            return null;
                        }
                        $pairs[] = [$key, (string) $item];
                    }
                }
            } else {
                return null;
            }
        }

        return $pairs;
    }

    /**
     * @throws RuntimeException
     */
    private static function scanStrictJsonTokens(
        string $json,
        int $maxDepth,
        int $maxNumberChars,
        int $maxExponent
    ): void {
        $len = strlen($json);
        $i = 0;
        /** @var list<array{type:'object'|'array', keys:array<string, true>, expect_key:bool}> */
        $stack = [];

        while ($i < $len) {
            $ch = $json[$i];
            if ($ch === ' ' || $ch === "\t" || $ch === "\r" || $ch === "\n") {
                $i++;
                continue;
            }

            if ($ch === '{') {
                if (count($stack) >= $maxDepth) {
                    throw new RuntimeException('JSON nesting depth exceeded.');
                }
                $stack[] = ['type' => 'object', 'keys' => [], 'expect_key' => true];
                $i++;
                continue;
            }
            if ($ch === '[') {
                if (count($stack) >= $maxDepth) {
                    throw new RuntimeException('JSON nesting depth exceeded.');
                }
                $stack[] = ['type' => 'array', 'keys' => [], 'expect_key' => false];
                $i++;
                continue;
            }
            if ($ch === '}' || $ch === ']') {
                array_pop($stack);
                $i++;
                continue;
            }
            if ($ch === ',') {
                $topIdx = count($stack) - 1;
                if ($topIdx >= 0 && $stack[$topIdx]['type'] === 'object') {
                    $stack[$topIdx]['expect_key'] = true;
                }
                $i++;
                continue;
            }
            if ($ch === ':') {
                $topIdx = count($stack) - 1;
                if ($topIdx >= 0 && $stack[$topIdx]['type'] === 'object') {
                    $stack[$topIdx]['expect_key'] = false;
                }
                $i++;
                continue;
            }
            if ($ch === '"') {
                $start = $i;
                $i++;
                while ($i < $len) {
                    if ($json[$i] === '\\') {
                        $i += 2;
                        continue;
                    }
                    if ($json[$i] === '"') {
                        $i++;
                        break;
                    }
                    $i++;
                }
                $topIdx = count($stack) - 1;
                if ($topIdx >= 0 && $stack[$topIdx]['type'] === 'object' && $stack[$topIdx]['expect_key']) {
                    $rawStringToken = substr($json, $start, $i - $start);
                    try {
                        $decodedKey = json_decode($rawStringToken, true, 2, JSON_THROW_ON_ERROR);
                    } catch (\JsonException) {
                        throw new RuntimeException('Invalid JSON object key string.');
                    }
                    if (!is_string($decodedKey)) {
                        throw new RuntimeException('Invalid JSON object key.');
                    }
                    if (isset($stack[$topIdx]['keys'][$decodedKey])) {
                        throw new RuntimeException('Duplicate JSON object key.');
                    }
                    $stack[$topIdx]['keys'][$decodedKey] = true;
                    $stack[$topIdx]['expect_key'] = false;
                }
                continue;
            }

            if ($ch === '-' || ($ch >= '0' && $ch <= '9')) {
                $numStart = $i;
                while ($i < $len) {
                    $nc = $json[$i];
                    if (
                        ($nc >= '0' && $nc <= '9')
                        || $nc === '-'
                        || $nc === '+'
                        || $nc === '.'
                        || $nc === 'e'
                        || $nc === 'E'
                    ) {
                        $i++;
                    } else {
                        break;
                    }
                }
                $numToken = substr($json, $numStart, $i - $numStart);
                if (strlen($numToken) > $maxNumberChars) {
                    throw new RuntimeException('JSON numeric token exceeds maximum allowed length.');
                }
                $ePos = stripos($numToken, 'e');
                if ($ePos !== false) {
                    $expStr = substr($numToken, $ePos + 1);
                    if (str_starts_with($expStr, '+') || str_starts_with($expStr, '-')) {
                        $expStr = substr($expStr, 1);
                    }
                    if ($expStr === '' || !ctype_digit($expStr) || strlen($expStr) > 5 || (int) $expStr > $maxExponent) {
                        throw new RuntimeException('JSON numeric exponent exceeds maximum allowed bound.');
                    }
                    $val = (float) $numToken;
                    if (!is_finite($val)) {
                        throw new RuntimeException('JSON numeric value overflowed to non-finite float.');
                    }
                }
                continue;
            }

            $i++;
        }
    }

    private static function decodedContainsNul(mixed $node): bool
    {
        if (is_string($node)) {
            return str_contains($node, "\x00");
        }
        if (is_array($node)) {
            foreach ($node as $key => $val) {
                if (is_string($key) && str_contains($key, "\x00")) {
                    return true;
                }
                if (self::decodedContainsNul($val)) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * @param string|list<string>|null $secret
     * @return list<string>|null
     */
    private static function normalizeSecrets(string|array|null $secret, ?string $previousSecret): ?array
    {
        if ($secret === null) {
            return null;
        }
        if (is_string($secret)) {
            if ($secret === '') {
                return null;
            }
            $candidates = [$secret];
        } else {
            if ($secret === []) {
                return null;
            }
            $candidates = $secret;
        }

        if ($previousSecret !== null && $previousSecret !== '') {
            $candidates[] = $previousSecret;
        }
        if (count($candidates) > self::MAX_SECRETS) {
            return null;
        }

        $unique = [];
        foreach ($candidates as $item) {
            if (!is_string($item)) {
                return null;
            }
            try {
                $clean = PaymosRedactor::validateWebhookSecret($item);
            } catch (InvalidArgumentException) {
                return null;
            }
            $unique[$clean] = true;
        }

        $result = array_keys($unique);

        return $result !== [] ? $result : null;
    }
}
