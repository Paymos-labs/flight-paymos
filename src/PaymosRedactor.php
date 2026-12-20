<?php

declare(strict_types=1);

namespace Paymos\Flight;

use InvalidArgumentException;

/**
 * Single-pass O(N) / O(1)-RAM Shift-Or Optional-CSI Bitmask NFA secret redactor,
 * Paymos credential validator, and ANSI/C1/control scrubber.
 *
 * Hardened against Wave 53 edge cases:
 * - Plain and escaped JSON `{"v1":"..."}` and spaced `v1= "   ..."` signatures
 * - Strict quote-matched `v1` key boundaries (zero false positives on unmatched `v1":0123456789abcdef \x1b[0m`)
 * - Request auth parameter smuggling (`Authorization: Basic realm=SECRETTOKEN99`, `Authorization: Basic id="SECRETTOKEN99"`)
 *   while preserving `WWW-Authenticate: Basic realm="Paymos"` challenges
 * - Repeated empty/whitespace quotes (`Bearer "" "" REALTOKEN99`) and leading whitespace inside quotes (`Bearer "   REALTOKEN99"`)
 * - Aborted CSI (`\x1b[\x1b[256 ...`) and CSI param/intermediate swallowing (`HMAC-SHA\x1b[256 mykey:SECRET99`, `HMAC-SHA\x1b[256:SECRET99`)
 * - Strictly O(N) time and bounded RAM on 64K backslashes, 1 MiB CSI floods, and repeated `Bearer:` x 50K
 * - Zero false positives on masked public keys (`pk_test_****`, `pk_live_****cdef`) and benign IDs (`inv_orders_live_1`)
 */
final class PaymosRedactor
{
    public const REDACTED = '[REDACTED]';
    public const MAX_CREDENTIAL_LENGTH = 256;
    public const MAX_DECODE_PASSES = 6;

    /** @var list<string> */
    public const CREDENTIAL_PREFIXES = [
        'pk_live_',
        'pk_test_',
        'rk_live_',
        'rk_test_',
        'sk_live_',
        'sk_test_',
        'rs_live_',
        'rs_test_',
        'whsec_',
        'wgt_',
    ];

    /** @var list<string> */
    public const SHORT_ANCHORED_PREFIXES = [
        'pk_',
        'rk_',
        'sk_',
        'rs_',
        'whsec_',
        'wgt_',
    ];

    private const CHALLENGE_PARAM_RE = '/\A(?:realm|error|error_description|error_uri|scope|charset|qop|nonce|opaque|algorithm|stale|domain)=\z/i';
    private const MASKED_PK_RE = '/\Apk_(?:live|test)_\*{4}[A-Za-z0-9_-]{0,4}[).]*\z/';
    private const MASKED_PK_TAIL_RE = '/\A\*{4}[A-Za-z0-9_-]{0,4}[).]*\z/';

    /**
     * @var array{
     *     keywords: list<string>,
     *     lengths: list<int>,
     *     accept_bits: list<int>,
     *     char_masks: list<array<int, int>>,
     *     active_by_byte: array<int, list<int>>
     * }|null
     */
    private static ?array $nfaTables = null;

    // -------------------------------------------------------------------------
    // Public control-char, UTF-8, and credential validation helpers
    // -------------------------------------------------------------------------

    public static function containsControlChar(?string $value): bool
    {
        if ($value === null || $value === '') {
            return false;
        }
        if (preg_match('//u', $value) !== 1) {
            return true;
        }
        if (preg_match('/[\x00-\x1F\x7F]/', $value) === 1) {
            return true;
        }

        return preg_match('/[\x{0080}-\x{009F}\x{2028}\x{2029}]/u', $value) === 1;
    }

    public static function containsFormatChar(?string $value): bool
    {
        if ($value === null || $value === '') {
            return false;
        }
        if (preg_match('//u', $value) !== 1) {
            return true;
        }

        return preg_match('/\p{Cf}/u', $value) === 1;
    }

    public static function hasOuterWhitespace(string $value): bool
    {
        if ($value === '') {
            return false;
        }
        if (preg_match('//u', $value) !== 1) {
            return true;
        }

        return preg_match('/\A[\s\p{Z}\x{0085}]|[\s\p{Z}\x{0085}]\z/u', $value) === 1;
    }

    public static function containsWhitespaceOrControl(?string $value): bool
    {
        if ($value === null || $value === '') {
            return false;
        }
        if (self::containsControlChar($value)) {
            return true;
        }

        return preg_match('/[\s\p{Z}\x{0085}]/u', $value) === 1;
    }

    public static function containsRawLoneJsonSurrogate(?string $value): bool
    {
        if ($value === null || $value === '' || !str_contains($value, '\\')) {
            return false;
        }
        $n = strlen($value);
        for ($i = 0; $i < $n; $i++) {
            if ($value[$i] !== '\\') {
                continue;
            }
            $bsStart = $i;
            while ($i < $n && $value[$i] === '\\') {
                $i++;
            }
            if ((($i - $bsStart) & 1) === 0 || $i >= $n) {
                $i--;
                continue;
            }
            if (($value[$i] === 'u' || $value[$i] === 'U') && $i + 4 < $n && ctype_xdigit(substr($value, $i + 1, 4))) {
                $cu = (int) hexdec(substr($value, $i + 1, 4));
                if ($cu >= 0xD800 && $cu <= 0xDBFF) {
                    if (
                        $i + 10 < $n
                        && $value[$i + 5] === '\\'
                        && ($value[$i + 6] === 'u' || $value[$i + 6] === 'U')
                        && ctype_xdigit(substr($value, $i + 7, 4))
                    ) {
                        $lo = (int) hexdec(substr($value, $i + 7, 4));
                        if ($lo >= 0xDC00 && $lo <= 0xDFFF) {
                            $i += 10;
                            continue;
                        }
                    }

                    return true;
                }
                if ($cu >= 0xDC00 && $cu <= 0xDFFF) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * Return true if $value contains a separator-anchored Paymos credential prefix
     * (pk_, rk_, sk_, rs_, whsec_, wgt_), while preserving benign IDs such as
     * inv_orders_live_1, orders_live_1, and task_live_1.
     */
    public static function containsAnchoredSecretPrefix(?string $value, bool $includeWidgetKey = true): bool
    {
        if ($value === null || strlen($value) < 3) {
            return false;
        }

        $length = strlen($value);
        for ($i = 0; $i <= $length - 3; $i++) {
            if ($i > 0 && self::isAsciiAlnum($value[$i - 1])) {
                continue;
            }
            $c = $value[$i];
            if (
                $c !== 'p' && $c !== 'P'
                && $c !== 'r' && $c !== 'R'
                && $c !== 's' && $c !== 'S'
                && $c !== 'w' && $c !== 'W'
            ) {
                continue;
            }
            foreach (self::SHORT_ANCHORED_PREFIXES as $prefix) {
                if (!$includeWidgetKey && $prefix === 'wgt_') {
                    continue;
                }
                if (self::startsWithAsciiCi($value, $i, $prefix)) {
                    return true;
                }
            }
        }

        return false;
    }

    public static function utf8Length(string $value): int
    {
        if ($value === '') {
            return 0;
        }
        $count = preg_match_all('/./us', $value);

        return is_int($count) ? $count : strlen($value);
    }

    /**
     * Count UTF-16 code units of a valid UTF-8 string (matching .NET string.Length).
     *
     * @throws InvalidArgumentException
     */
    public static function utf16CodeUnitLength(string $value): int
    {
        if ($value === '') {
            return 0;
        }
        if (preg_match('//u', $value) !== 1) {
            throw new InvalidArgumentException('Value must be valid UTF-8.');
        }

        $len = strlen($value);
        $units = 0;
        $i = 0;
        while ($i < $len) {
            $b = ord($value[$i]);
            if ($b < 0x80) {
                $units += 1;
                $i += 1;
            } elseif ($b < 0xE0) {
                $units += 1;
                $i += 2;
            } elseif ($b < 0xF0) {
                $units += 1;
                $i += 3;
            } else {
                // Supplementary plane code points (U+10000..U+10FFFF) take 2 UTF-16 code units
                $units += 2;
                $i += 4;
            }
        }

        return $units;
    }

    /**
     * Return a log-safe masked representation of a Paymos key.
     * Public API keys (`pk_live_*` / `pk_test_*`) keep their prefix; secrets return `****`.
     */
    public static function maskKey(?string $key): string
    {
        if ($key === null || trim($key) === '') {
            return '(not configured)';
        }
        if (self::containsControlChar($key)) {
            return '(invalid)';
        }
        if (preg_match('/\A(pk_(?:live|test)_)([\x21-\x7E]+)\z/', $key, $m) === 1) {
            $prefix = $m[1];
            $suffix = $m[2];
            if (strlen($suffix) < 8) {
                return $prefix . '****';
            }

            return $prefix . '****' . substr($suffix, -4);
        }

        return '****';
    }

    /**
     * Validate and classify a Paymos Merchant API key (`pk_live_*`, `pk_test_*`, `rk_live_*`, `rk_test_*`).
     *
     * @return array{role:'payment'|'payout', environment:'live'|'sandbox', masked_key:string}
     * @throws InvalidArgumentException
     */
    public static function classifyApiKey(string $apiKey): array
    {
        if ($apiKey === '') {
            throw new InvalidArgumentException('API key is required.');
        }
        if (strlen($apiKey) > self::MAX_CREDENTIAL_LENGTH) {
            throw new InvalidArgumentException('API key exceeds maximum allowed length.');
        }
        if (
            self::containsWhitespaceOrControl($apiKey)
            || !self::isPrintableAsciiOnly($apiKey)
            || str_contains($apiKey, ':')
        ) {
            throw new InvalidArgumentException(
                'API key must contain printable ASCII characters without ":", whitespace, or controls.'
            );
        }
        if (self::startsWithAsciiCi($apiKey, 0, 'wgt_')) {
            throw new InvalidArgumentException(
                'Widget keys (wgt_*) are public client keys and cannot sign Merchant API requests.'
            );
        }
        if (preg_match('/\A(pk|rk)_(live|test)_([!-9;-~]+)\z/', $apiKey, $matches) !== 1) {
            throw new InvalidArgumentException(
                'API key must use a strict lowercase prefix: pk_live_, pk_test_, rk_live_, or rk_test_.'
            );
        }

        return [
            'role'        => $matches[1] === 'pk' ? 'payment' : 'payout',
            'environment' => $matches[2] === 'live' ? 'live' : 'sandbox',
            'masked_key'  => self::maskKey($apiKey),
        ];
    }

    /**
     * Validate a Paymos Merchant API signing secret (`sk_live_*` or `sk_test_*`).
     *
     * @return 'live'|'sandbox'
     * @throws InvalidArgumentException
     */
    public static function validateApiSecret(string $apiSecret): string
    {
        if ($apiSecret === '') {
            throw new InvalidArgumentException('API secret is required.');
        }
        if (strlen($apiSecret) > self::MAX_CREDENTIAL_LENGTH) {
            throw new InvalidArgumentException('API secret exceeds maximum allowed length.');
        }
        if (self::containsWhitespaceOrControl($apiSecret) || !self::isPrintableAsciiOnly($apiSecret)) {
            throw new InvalidArgumentException(
                'API secret must contain printable non-whitespace ASCII characters without controls.'
            );
        }
        if (preg_match('/\Ask_(live|test)_([\x21-\x7E]+)\z/', $apiSecret, $matches) !== 1) {
            throw new InvalidArgumentException('API secret must use a strict lowercase prefix: sk_live_ or sk_test_.');
        }

        return $matches[1] === 'live' ? 'live' : 'sandbox';
    }

    /**
     * Validate that apiKey and apiSecret are valid and belong to the same environment.
     *
     * @return array{role:'payment'|'payout', environment:'live'|'sandbox', masked_key:string}
     * @throws InvalidArgumentException
     */
    public static function validateCredentialPair(string $apiKey, string $apiSecret): array
    {
        $meta = self::classifyApiKey($apiKey);
        $secretEnv = self::validateApiSecret($apiSecret);
        if ($meta['environment'] !== $secretEnv) {
            throw new InvalidArgumentException(
                'API key and API secret environments must match (live with sk_live_, test with sk_test_).'
            );
        }

        return $meta;
    }

    /**
     * Validate a Paymos webhook signing secret (`whsec_<printable-ascii>`).
     *
     * @throws InvalidArgumentException
     */
    public static function validateWebhookSecret(string $secret): string
    {
        if ($secret === '') {
            throw new InvalidArgumentException('Webhook secret is required.');
        }
        if (strlen($secret) > self::MAX_CREDENTIAL_LENGTH) {
            throw new InvalidArgumentException('Webhook secret exceeds maximum allowed length.');
        }
        if (
            self::containsWhitespaceOrControl($secret)
            || !self::isPrintableAsciiOnly($secret)
            || preg_match('/\Awhsec_[\x21-\x7E]+\z/', $secret) !== 1
        ) {
            throw new InvalidArgumentException(
                'Webhook secret must match whsec_<printable-ascii> without whitespace or controls.'
            );
        }

        return $secret;
    }

    /**
     * Return bounded multi-pass escape-decoded text variants (raw + up to 6 passes).
     *
     * @return list<string>
     */
    public static function decodeEscapedVariants(?string $text): array
    {
        if ($text === null || $text === '') {
            return [];
        }

        $variants = [$text];
        if (!str_contains($text, '\\') && !str_contains($text, '%')) {
            return $variants;
        }

        $current = [
            'text'        => $text,
            'starts'      => null,
            'ends'        => null,
            'base_offset' => 0,
        ];

        for ($pass = 0; $pass < self::MAX_DECODE_PASSES; $pass++) {
            $decoded = self::decodeOnePass($current);
            if (!$decoded['changed']) {
                break;
            }
            $current = $decoded['state'];
            $variants[] = $current['text'];
        }

        return $variants;
    }

    // -------------------------------------------------------------------------
    // Public O(N) ANSI scrubbing, redaction, and truncation API
    // -------------------------------------------------------------------------

    /**
     * Strip ANSI CSI/SGR/OSC/DCS/SOS/PM/APC/nF/2-byte ESC/C1 and C0/DEL/U+2028/U+2029 controls in O(N) time.
     */
    public static function stripAnsiAndControls(?string $text): string
    {
        if ($text === null || $text === '') {
            return '';
        }

        return self::sanitizeWithMap($text, false)['clean'];
    }

    /**
     * Scrub ANSI/control sequences, Paymos credentials, auth headers, webhook signatures,
     * and explicit secrets in single-pass O(N) time and bounded memory.
     *
     * @param list<string> $secretValues
     */
    public static function redactSecrets(?string $value, array $secretValues = []): string
    {
        if ($value === null || $value === '') {
            return '';
        }

        $uniqueSecrets = [];
        $maxSecretLen = 0;
        foreach ($secretValues as $secret) {
            $sLen = strlen($secret);
            if ($sLen >= 4) {
                $uniqueSecrets[$secret] = true;
                if ($sLen > $maxSecretLen) {
                    $maxSecretLen = $sLen;
                }
            }
        }
        $sortedSecrets = array_keys($uniqueSecrets);
        usort($sortedSecrets, static fn(string $a, string $b): int => strlen($b) <=> strlen($a));

        $hasEscOrHigh = preg_match('/[\x1B\x80-\x9F]/', $value);
        if ($hasEscOrHigh === false) {
            return self::REDACTED;
        }
        $needsRawMap = $hasEscOrHigh === 1;

        $sanitized = self::sanitizeWithMap($value, $needsRawMap);
        $clean = $sanitized['clean'];
        $rawToClean = $sanitized['raw_to_clean'];
        if ($clean === '') {
            return '';
        }

        $cleanSpans = [];
        $cleanLen = strlen($clean);

        // 1) Unwindowed Pass 0 over full $clean (zero offset-map RAM, zero seam leaks)
        if (!self::collectRedactionSpans($clean, null, null, 0, $sortedSecrets, $cleanSpans)) {
            return self::REDACTED;
        }

        // 2) Safe-boundary cluster-anchored decode passes over $clean when escapes (\ or %) exist
        $exceededDepth = false;
        if (!self::scanDecodeClusters($clean, $sortedSecrets, $maxSecretLen, $cleanSpans, $exceededDepth)) {
            return self::REDACTED;
        }
        if ($exceededDepth) {
            return self::REDACTED;
        }

        // 3) When ESC/C1 bytes exist in raw input, run unwindowed O(1)-RAM Shift-Or Optional-CSI NFA
        if ($needsRawMap && $rawToClean !== null) {
            $rawLen = strlen($value);
            $rawSpans = [];
            self::scanRawEscNfa($value, $rawSpans);

            // Also match explicit $secretValues across non-SGR ESC projections when supplied
            if ($sortedSecrets !== []) {
                $windowSize = 65536;
                $overlap = max(2048, min(32768, $maxSecretLen * 4));
                $step = $windowSize - $overlap;
                for ($offset = 0; $offset < $rawLen; $offset += $step) {
                    $slice = $rawLen <= $windowSize ? $value : substr($value, $offset, $windowSize);
                    $proj = self::buildPreservingProjection($slice, $offset, false);
                    foreach ($sortedSecrets as $secret) {
                        self::collectSubstringSpans($proj['text'], $secret, false, $proj['starts'], $proj['ends'], 0, $rawSpans);
                    }
                    if ($proj['has_non_sgr_params']) {
                        unset($proj);
                        $projFinal = self::buildPreservingProjection($slice, $offset, true);
                        foreach ($sortedSecrets as $secret) {
                            self::collectSubstringSpans($projFinal['text'], $secret, false, $projFinal['starts'], $projFinal['ends'], 0, $rawSpans);
                        }
                        unset($projFinal);
                    } else {
                        unset($proj);
                    }
                    if ($rawLen <= $windowSize || $offset + $windowSize >= $rawLen) {
                        break;
                    }
                }
            }

            foreach ($rawSpans as [$rStart, $rEnd]) {
                if ($rStart < 0 || $rEnd > $rawLen || $rEnd <= $rStart) {
                    continue;
                }
                $cStart = self::u32At($rawToClean, $rStart);
                $cEnd = self::u32At($rawToClean, $rEnd);
                if ($cEnd > $cStart) {
                    $cleanSpans[] = [$cStart, $cEnd];
                }
            }
        }

        if ($cleanSpans === []) {
            return $clean;
        }

        $out = self::applySpans($clean, $cleanSpans);

        // Post-redaction fail-closed residual check
        $residual = [];
        $residualExceeded = false;
        if (
            !self::collectRedactionSpans($out, null, null, 0, $sortedSecrets, $residual)
            || !self::scanDecodeClusters($out, $sortedSecrets, $maxSecretLen, $residual, $residualExceeded)
            || $residualExceeded
            || $residual !== []
        ) {
            return self::REDACTED;
        }

        return $out;
    }

    /**
     * Redact secrets and scrub ANSI/controls for safe display or logging.
     *
     * @param list<string> $secretValues
     */
    public static function sanitizeForDisplay(?string $text, array $secretValues = []): string
    {
        if ($text === null || $text === '') {
            return '';
        }

        return trim(self::redactSecrets($text, $secretValues));
    }

    /**
     * Redact secrets, scrub controls, sanitize ellipsis, and truncate to <= $maxLen Unicode code points
     * with post-concatenation fail-closed verification.
     *
     * @param list<string> $secretValues
     * @throws InvalidArgumentException
     */
    public static function redactAndTruncate(
        ?string $text,
        int $maxLen,
        array $secretValues = [],
        string $ellipsis = '...'
    ): string {
        if ($maxLen < 0) {
            throw new InvalidArgumentException('maxLen must be a non-negative integer.');
        }
        if (preg_match('//u', $ellipsis) !== 1) {
            throw new InvalidArgumentException('ellipsis must be valid UTF-8.');
        }
        if ($maxLen === 0 || $text === null || $text === '') {
            return '';
        }

        $sanitized = self::sanitizeForDisplay($text, $secretValues);
        if (self::utf8Length($sanitized) <= $maxLen) {
            return $sanitized;
        }

        $safeEllipsis = self::sanitizeForDisplay($ellipsis, $secretValues);
        if (self::containsAnchoredSecretPrefix($safeEllipsis)) {
            $safeEllipsis = '...';
        }
        $ellipsisLen = self::utf8Length($safeEllipsis);

        if ($ellipsisLen >= $maxLen) {
            $truncated = self::utf8Slice($sanitized, $maxLen);
        } else {
            $truncated = self::utf8Slice($sanitized, $maxLen - $ellipsisLen) . $safeEllipsis;
        }

        $verified = self::redactSecrets($truncated, $secretValues);
        if ($verified !== $truncated || self::utf8Length($verified) > $maxLen) {
            return self::utf8Slice(self::REDACTED, $maxLen);
        }

        return $verified;
    }

    // -------------------------------------------------------------------------
    // Internal O(N) ANSI/C1 sanitization & Shift-Or Optional-CSI Bitmask NFA
    // -------------------------------------------------------------------------

    private static function u32At(string $bin, int $idx): int
    {
        $o = $idx * 4;

        return (ord($bin[$o]) << 24)
            | (ord($bin[$o + 1]) << 16)
            | (ord($bin[$o + 2]) << 8)
            | ord($bin[$o + 3]);
    }

    private static function isAsciiAlnum(string $ch): bool
    {
        $o = ord($ch);

        return ($o >= 0x30 && $o <= 0x39)
            || ($o >= 0x41 && $o <= 0x5A)
            || ($o >= 0x61 && $o <= 0x7A);
    }

    private static function isPrintableAsciiOnly(string $value): bool
    {
        return preg_match('/\A[\x21-\x7E]+\z/', $value) === 1;
    }

    private static function startsWithAsciiCi(string $haystack, int $offset, string $needle): bool
    {
        $needleLen = strlen($needle);
        if ($offset < 0 || $offset + $needleLen > strlen($haystack)) {
            return false;
        }

        return strncasecmp(substr($haystack, $offset, $needleLen), $needle, $needleLen) === 0;
    }

    private static function utf8Slice(string $text, int $maxChars): string
    {
        if ($maxChars <= 0 || $text === '') {
            return '';
        }
        if (preg_match('/\A.{0,' . $maxChars . '}/us', $text, $m) === 1) {
            return $m[0];
        }

        return substr($text, 0, $maxChars);
    }

    private static function validUtf8MultibyteLen(string $text, int $i, int $len): int
    {
        $b0 = ord($text[$i]);
        if ($b0 >= 0xC2 && $b0 <= 0xDF) {
            if ($i + 1 < $len) {
                $b1 = ord($text[$i + 1]);
                if ($b1 >= 0x80 && $b1 <= 0xBF) {
                    return 2;
                }
            }

            return 0;
        }
        if ($b0 >= 0xE0 && $b0 <= 0xEF) {
            if ($i + 2 < $len) {
                $b1 = ord($text[$i + 1]);
                $b2 = ord($text[$i + 2]);
                if ($b2 < 0x80 || $b2 > 0xBF) {
                    return 0;
                }
                if ($b0 === 0xE0) {
                    return ($b1 >= 0xA0 && $b1 <= 0xBF) ? 3 : 0;
                }
                if ($b0 === 0xED) {
                    return ($b1 >= 0x80 && $b1 <= 0x9F) ? 3 : 0;
                }

                return ($b1 >= 0x80 && $b1 <= 0xBF) ? 3 : 0;
            }

            return 0;
        }
        if ($b0 >= 0xF0 && $b0 <= 0xF4) {
            if ($i + 3 < $len) {
                $b1 = ord($text[$i + 1]);
                $b2 = ord($text[$i + 2]);
                $b3 = ord($text[$i + 3]);
                if ($b2 < 0x80 || $b2 > 0xBF || $b3 < 0x80 || $b3 > 0xBF) {
                    return 0;
                }
                if ($b0 === 0xF0) {
                    return ($b1 >= 0x90 && $b1 <= 0xBF) ? 4 : 0;
                }
                if ($b0 === 0xF4) {
                    return ($b1 >= 0x80 && $b1 <= 0x8F) ? 4 : 0;
                }

                return ($b1 >= 0x80 && $b1 <= 0xBF) ? 4 : 0;
            }

            return 0;
        }

        return 0;
    }

    private static function scanStringEscapeEnd(string $text, int $start, int $len, bool $allowBel): int
    {
        $i = $start;
        while ($i < $len) {
            $cur = ord($text[$i]);
            if ($allowBel && $cur === 0x07) {
                return $i + 1;
            }
            if ($cur === 0x1B) {
                if ($i + 1 < $len && ord($text[$i + 1]) === 0x5C) {
                    return $i + 2;
                }

                return $i;
            }
            if ($cur === 0xC2 && $i + 1 < $len && ord($text[$i + 1]) === 0x9C) {
                return $i + 2;
            }
            if ($cur >= 0xC2) {
                $utf8Len = self::validUtf8MultibyteLen($text, $i, $len);
                if ($utf8Len > 0) {
                    $i += $utf8Len;
                    continue;
                }
            }
            if ($cur === 0x9C) {
                return $i + 1;
            }
            if ($cur === 0x0A || $cur === 0x0D) {
                return $i;
            }
            $i++;
        }

        return $i;
    }

    /**
     * Amortized O(N) matcher for a re-fused OSC/DCS/SOS/PM/APC string escape following
     * a bare ESC (`$pendingBareEsc`), using a monotonic failed-scan high-water mark so
     * failed scans never revisit bytes across the entire input.
     *
     * Transparently skips standard SGR / strip CSI sequences embedded inside the payload
     * and returns the index immediately after an explicit terminator (`\x07` when `$allowBel`,
     * or `\x1b\\` / `\xC2\x9C` / `\x9C`). Returns -1 on any bare ESC, non-strip CSI, C1,
     * CR/LF, or EOF blocker while advancing `$failedHighWater`.
     */
    private static function scanRefusedStringEscapeEnd(
        string $text,
        int $start,
        int $len,
        bool $allowBel,
        int &$failedHighWater
    ): int {
        if ($start < $failedHighWater) {
            return -1;
        }

        $i = $start;
        while ($i < $len) {
            $cur = ord($text[$i]);
            if ($allowBel && $cur === 0x07) {
                return $i + 1;
            }
            if ($cur === 0x1B) {
                if ($i + 1 < $len && ord($text[$i + 1]) === 0x5C) {
                    return $i + 2;
                }
                $peek = $i + 1;
                while ($peek < $len && self::isVt500IgnoredControl(ord($text[$peek]))) {
                    $peek++;
                }
                if ($peek < $len && ord($text[$peek]) === 0x5B) {
                    $csi = self::scanCsiSequence($text, $peek + 1, $len);
                    if (self::isStandardStripCsi($text, $peek + 1, $csi['param_end'], $csi['inter_end'], $csi['final_pos'], $csi['final_byte'])) {
                        $i = $csi['next_pos'];
                        continue;
                    }
                }
                if ($i > $failedHighWater) {
                    $failedHighWater = $i;
                }

                return -1;
            }
            if ($cur === 0xC2 && $i + 1 < $len) {
                $next = ord($text[$i + 1]);
                if ($next === 0x9C) {
                    return $i + 2;
                }
                if ($next === 0x9B) {
                    $csi = self::scanCsiSequence($text, $i + 2, $len);
                    if (self::isStandardStripCsi($text, $i + 2, $csi['param_end'], $csi['inter_end'], $csi['final_pos'], $csi['final_byte'])) {
                        $i = $csi['next_pos'];
                        continue;
                    }
                }
                if ($next >= 0x80 && $next <= 0x9F) {
                    if ($i > $failedHighWater) {
                        $failedHighWater = $i;
                    }

                    return -1;
                }
            }
            if ($cur >= 0xC2) {
                $utf8Len = self::validUtf8MultibyteLen($text, $i, $len);
                if ($utf8Len > 0) {
                    $i += $utf8Len;
                    continue;
                }
            }
            if ($cur === 0x9C) {
                return $i + 1;
            }
            if ($cur === 0x9B) {
                $csi = self::scanCsiSequence($text, $i + 1, $len);
                if (self::isStandardStripCsi($text, $i + 1, $csi['param_end'], $csi['inter_end'], $csi['final_pos'], $csi['final_byte'])) {
                    $i = $csi['next_pos'];
                    continue;
                }
            }
            if (($cur >= 0x80 && $cur <= 0x9F) || $cur === 0x0A || $cur === 0x0D) {
                if ($i > $failedHighWater) {
                    $failedHighWater = $i;
                }

                return -1;
            }
            $i++;
        }

        if ($len > $failedHighWater) {
            $failedHighWater = $len;
        }

        return -1;
    }

    private static function isVt500IgnoredControl(int $b): bool
    {
        return $b === 0x7F || ($b >= 0x00 && $b <= 0x1F && $b !== 0x18 && $b !== 0x1A && $b !== 0x1B);
    }

    /**
     * Scan CSI parameter bytes (0x30..0x3F), intermediate bytes (0x20..0x2F), and optional final byte (0x40..0x7E)
     * while ignoring embedded VT500 C0 controls (0x00..0x1F except CAN/SUB/ESC) and DEL (0x7F).
     *
     * @return array{param_end:int, inter_end:int, final_pos:int, final_byte:int, next_pos:int}
     */
    private static function scanCsiSequence(string $buf, int $paramStart, int $len): array
    {
        $j = $paramStart;
        while ($j < $len) {
            $b = ord($buf[$j]);
            if (($b >= 0x30 && $b <= 0x3F) || self::isVt500IgnoredControl($b)) {
                $j++;
            } else {
                break;
            }
        }
        $paramEnd = $j;
        while ($j < $len) {
            $b = ord($buf[$j]);
            if (($b >= 0x20 && $b <= 0x2F) || self::isVt500IgnoredControl($b)) {
                $j++;
            } else {
                break;
            }
        }
        $interEnd = $j;
        $finalPos = -1;
        $finalByte = 0;
        if ($j < $len) {
            $fb = ord($buf[$j]);
            if ($fb >= 0x40 && $fb <= 0x7E) {
                $finalPos = $j;
                $finalByte = $fb;
                $j++;
            }
        }

        return [
            'param_end'  => $paramEnd,
            'inter_end'  => $interEnd,
            'final_pos'  => $finalPos,
            'final_byte' => $finalByte,
            'next_pos'   => $j,
        ];
    }

    private static function hasNonIgnoredBytes(string $raw, int $start, int $end): bool
    {
        for ($p = $start; $p < $end; $p++) {
            if (!self::isVt500IgnoredControl(ord($raw[$p]))) {
                return true;
            }
        }

        return false;
    }

    private static function csiParamsMatchChars(string $raw, int $start, int $end, string $allowed, bool $requireLeadingQuestion = false): bool
    {
        $seenAny = false;
        for ($p = $start; $p < $end; $p++) {
            $b = ord($raw[$p]);
            if (self::isVt500IgnoredControl($b)) {
                continue;
            }
            if (!$seenAny) {
                $seenAny = true;
                if ($requireLeadingQuestion) {
                    if ($raw[$p] !== '?') {
                        return false;
                    }
                    continue;
                }
            }
            if (!str_contains($allowed, $raw[$p])) {
                return false;
            }
        }

        return $requireLeadingQuestion ? $seenAny : true;
    }

    private static function isSgrCsi(string $raw, int $paramStart, int $paramEnd, int $interEnd, int $finalPos, int $finalByte): bool
    {
        if ($finalPos === -1 || $finalByte !== 0x6D || self::hasNonIgnoredBytes($raw, $paramEnd, $interEnd)) {
            return false;
        }

        return self::csiParamsMatchChars($raw, $paramStart, $paramEnd, '0123456789;:?', false);
    }

    private static function isStandardStripCsi(
        string $raw,
        int $paramStart,
        int $paramEnd,
        int $interEnd,
        int $finalPos,
        int $finalByte
    ): bool {
        if ($finalPos === -1 || self::hasNonIgnoredBytes($raw, $paramEnd, $interEnd)) {
            return false;
        }
        if ($finalByte === 0x6D) { // m (SGR)
            return self::csiParamsMatchChars($raw, $paramStart, $paramEnd, '0123456789;:?', false);
        }
        if ($finalByte === 0x4B || $finalByte === 0x4A) { // K, J (erase)
            return self::csiParamsMatchChars($raw, $paramStart, $paramEnd, '0123456789;?', false);
        }
        if ($finalByte === 0x48 || $finalByte === 0x66) { // H, f (cursor)
            return self::csiParamsMatchChars($raw, $paramStart, $paramEnd, '0123456789;', false);
        }
        if ($finalByte === 0x68 || $finalByte === 0x6C) { // ?Nh, ?Nl (DEC private mode)
            return self::csiParamsMatchChars($raw, $paramStart, $paramEnd, '0123456789;', true);
        }

        return false;
    }

    /**
     * @return array{clean: string, raw_to_clean: ?string}
     */
    private static function sanitizeWithMap(string $text, bool $buildMap): array
    {
        $len = strlen($text);
        if ($len === 0) {
            return [
                'clean'        => '',
                'raw_to_clean' => $buildMap ? pack('N', 0) : null,
            ];
        }

        $out = '';
        $map = '';
        $cleanPos = 0;
        $i = 0;

        while ($i < $len) {
            $b = ord($text[$i]);

            // Fast ASCII printable slice (0x20..0x7E)
            if ($b >= 0x20 && $b <= 0x7E) {
                $runStart = $i;
                $i++;
                while ($i < $len) {
                    $nb = ord($text[$i]);
                    if ($nb < 0x20 || $nb > 0x7E) {
                        break;
                    }
                    $i++;
                }
                $runLen = $i - $runStart;
                $out .= substr($text, $runStart, $runLen);
                if ($buildMap) {
                    for ($k = 0; $k < $runLen; $k++) {
                        $map .= pack('N', $cleanPos + $k);
                    }
                }
                $cleanPos += $runLen;
                continue;
            }

            // 7-bit ESC sequences (ignoring embedded VT500 C0/DEL controls)
            if ($b === 0x1B) {
                $seqStart = $i;
                $p = $i + 1;
                while ($p < $len && self::isVt500IgnoredControl(ord($text[$p]))) {
                    $p++;
                }
                if ($p >= $len) {
                    $i = $p;
                } else {
                    $next = ord($text[$p]);
                    if ($next === 0x5B) {
                        $csi = self::scanCsiSequence($text, $p + 1, $len);
                        $i = $csi['next_pos'];
                    } elseif ($next === 0x5D) {
                        $i = self::scanStringEscapeEnd($text, $p + 1, $len, true);
                    } elseif ($next === 0x50 || $next === 0x58 || $next === 0x5E || $next === 0x5F) {
                        $i = self::scanStringEscapeEnd($text, $p + 1, $len, false);
                    } elseif ($next >= 0x20 && $next <= 0x2F) {
                        $i = $p + 1;
                        while ($i < $len) {
                            $nb = ord($text[$i]);
                            if (($nb >= 0x20 && $nb <= 0x2F) || self::isVt500IgnoredControl($nb)) {
                                $i++;
                            } else {
                                break;
                            }
                        }
                        if ($i < $len && ord($text[$i]) >= 0x30 && ord($text[$i]) <= 0x7E) {
                            $i++;
                        }
                    } elseif ($next >= 0x30 && $next <= 0x7E) {
                        $i = $p + 1;
                    } else {
                        $i = $p;
                    }
                }

                if ($buildMap) {
                    $map .= str_repeat(pack('N', $cleanPos), $i - $seqStart);
                }
                continue;
            }

            // C0 controls (0x00..0x1F except 0x1B) and DEL (0x7F)
            if ($b < 0x20 || $b === 0x7F) {
                $out .= ' ';
                if ($buildMap) {
                    $map .= pack('N', $cleanPos);
                }
                $cleanPos++;
                $i++;
                continue;
            }

            // UTF-8 C1 control block U+0080..U+009F (0xC2 0x80..0x9F)
            if ($b === 0xC2 && $i + 1 < $len) {
                $next = ord($text[$i + 1]);
                if ($next >= 0x80 && $next <= 0x9F) {
                    $seqStart = $i;
                    if ($next === 0x9B) {
                        $csi = self::scanCsiSequence($text, $i + 2, $len);
                        $i = $csi['next_pos'];
                        if ($buildMap) {
                            $map .= str_repeat(pack('N', $cleanPos), $i - $seqStart);
                        }
                    } elseif ($next === 0x9D) {
                        $i = self::scanStringEscapeEnd($text, $i + 2, $len, true);
                        if ($buildMap) {
                            $map .= str_repeat(pack('N', $cleanPos), $i - $seqStart);
                        }
                    } elseif ($next === 0x90 || $next === 0x98 || $next === 0x9E || $next === 0x9F) {
                        $i = self::scanStringEscapeEnd($text, $i + 2, $len, false);
                        if ($buildMap) {
                            $map .= str_repeat(pack('N', $cleanPos), $i - $seqStart);
                        }
                    } else {
                        $out .= ' ';
                        if ($buildMap) {
                            $packed = pack('N', $cleanPos);
                            $map .= $packed . $packed;
                        }
                        $cleanPos++;
                        $i += 2;
                    }
                    continue;
                }
            }

            // Unicode Line / Paragraph Separator U+2028 / U+2029
            if ($b === 0xE2 && $i + 2 < $len && ord($text[$i + 1]) === 0x80) {
                $third = ord($text[$i + 2]);
                if ($third === 0xA8 || $third === 0xA9) {
                    $out .= ' ';
                    if ($buildMap) {
                        $packed = pack('N', $cleanPos);
                        $map .= $packed . $packed . $packed;
                    }
                    $cleanPos++;
                    $i += 3;
                    continue;
                }
            }

            // Valid UTF-8 multibyte character (kept verbatim)
            if ($b >= 0xC2) {
                $utf8Len = self::validUtf8MultibyteLen($text, $i, $len);
                if ($utf8Len > 0) {
                    $out .= substr($text, $i, $utf8Len);
                    if ($buildMap) {
                        for ($k = 0; $k < $utf8Len; $k++) {
                            $map .= pack('N', $cleanPos + $k);
                        }
                    }
                    $cleanPos += $utf8Len;
                    $i += $utf8Len;
                    continue;
                }
            }

            // Invalid raw 8-bit C1 bytes (0x80..0x9F outside valid UTF-8)
            if ($b <= 0x9F) {
                $seqStart = $i;
                if ($b === 0x9B) {
                    $csi = self::scanCsiSequence($text, $i + 1, $len);
                    $i = $csi['next_pos'];
                } elseif ($b === 0x9D) {
                    $i = self::scanStringEscapeEnd($text, $i + 1, $len, true);
                } elseif ($b === 0x90 || $b === 0x98 || $b === 0x9E || $b === 0x9F) {
                    $i = self::scanStringEscapeEnd($text, $i + 1, $len, false);
                } else {
                    $i++;
                }
                if ($buildMap) {
                    $map .= str_repeat(pack('N', $cleanPos), $i - $seqStart);
                }
                continue;
            }

            // Other non-UTF-8 high bytes (>= 0xA0) kept verbatim
            $out .= $text[$i];
            if ($buildMap) {
                $map .= pack('N', $cleanPos);
            }
            $cleanPos++;
            $i++;
        }

        if ($buildMap) {
            $map .= pack('N', $cleanPos);
        }

        return [
            'clean'        => $out,
            'raw_to_clean' => $buildMap ? $map : null,
        ];
    }

    /**
     * @return array{text: string, starts: string, ends: string, has_non_sgr_params: bool}
     */
    private static function buildPreservingProjection(string $slice, int $baseOffset, bool $stripNonSgrCsiParams): array
    {
        $len = strlen($slice);
        $out = '';
        $starts = '';
        $ends = '';
        $hasNonSgrParams = false;
        $pendingBareEsc = false;
        $refusedFailBel = -1;
        $refusedFailSt = -1;
        $i = 0;

        while ($i < $len) {
            $b = ord($slice[$i]);

            // Bare-ESC + inner-CSI / amortized O(N) explicit-terminator OSC/DCS/SOS/PM/APC re-fusion
            $csiIntroLen = 0;
            if ($pendingBareEsc) {
                if (self::isVt500IgnoredControl($b)) {
                    $i++;
                    continue;
                }
                if ($b === 0x5B) {
                    $pendingBareEsc = false;
                    $csiIntroLen = 1;
                } elseif ($b === 0x5D || $b === 0x50 || $b === 0x58 || $b === 0x5E || $b === 0x5F) {
                    $pendingBareEsc = false;
                    if ($b === 0x5D) {
                        $refusedEnd = self::scanRefusedStringEscapeEnd($slice, $i + 1, $len, true, $refusedFailBel);
                    } else {
                        $refusedEnd = self::scanRefusedStringEscapeEnd($slice, $i + 1, $len, false, $refusedFailSt);
                    }
                    if ($refusedEnd !== -1) {
                        $i = $refusedEnd;
                        continue;
                    }
                }
            }

            if ($csiIntroLen === 0 && $b >= 0x20 && $b <= 0x7E) {
                $pendingBareEsc = false;
                $runStart = $i;
                $i++;
                while ($i < $len) {
                    $nb = ord($slice[$i]);
                    if ($nb < 0x20 || $nb > 0x7E) {
                        break;
                    }
                    $i++;
                }
                $out .= substr($slice, $runStart, $i - $runStart);
                for ($k = $runStart; $k < $i; $k++) {
                    $starts .= pack('N', $baseOffset + $k);
                    $ends .= pack('N', $baseOffset + $k + 1);
                }
                continue;
            }

            if ($csiIntroLen === 0) {
                if ($b === 0x1B) {
                    $peekAfterEsc = $i + 1;
                    while ($peekAfterEsc < $len && self::isVt500IgnoredControl(ord($slice[$peekAfterEsc]))) {
                        $peekAfterEsc++;
                    }
                    if ($peekAfterEsc < $len && ord($slice[$peekAfterEsc]) === 0x5B) {
                        $csiIntroLen = $peekAfterEsc - $i + 1;
                    }
                } elseif ($b === 0xC2 && $i + 1 < $len && ord($slice[$i + 1]) === 0x9B) {
                    $csiIntroLen = 2;
                } elseif ($b === 0x9B) {
                    $csiIntroLen = 1;
                }
            }

            if ($csiIntroLen > 0) {
                $paramStart = $i + $csiIntroLen;
                $csi = self::scanCsiSequence($slice, $paramStart, $len);
                $paramEnd = $csi['param_end'];
                $interEnd = $csi['inter_end'];
                $finalPos = $csi['final_pos'];
                $finalByte = $csi['final_byte'];
                $j = $csi['next_pos'];

                if (self::isStandardStripCsi($slice, $paramStart, $paramEnd, $interEnd, $finalPos, $finalByte)) {
                    $i = $j;
                    continue;
                }

                if (self::hasNonIgnoredBytes($slice, $paramStart, $interEnd)) {
                    $hasNonSgrParams = true;
                }

                if ($stripNonSgrCsiParams) {
                    if ($finalPos !== -1) {
                        $out .= chr($finalByte);
                        $starts .= pack('N', $baseOffset + $finalPos);
                        $ends .= pack('N', $baseOffset + $finalPos + 1);
                    }
                    $i = $j;
                    continue;
                }

                for ($k = $paramStart; $k < $j; $k++) {
                    if (!self::isVt500IgnoredControl(ord($slice[$k]))) {
                        $out .= $slice[$k];
                        $starts .= pack('N', $baseOffset + $k);
                        $ends .= pack('N', $baseOffset + $k + 1);
                    }
                }
                $i = $j;
                continue;
            }

            if ($b === 0x1B) {
                $p = $i + 1;
                while ($p < $len && self::isVt500IgnoredControl(ord($slice[$p]))) {
                    $p++;
                }
                if ($p >= $len) {
                    $pendingBareEsc = true;
                    $i = $p;
                    continue;
                }
                $next = ord($slice[$p]);
                if ($next === 0x5D) {
                    $i = self::scanStringEscapeEnd($slice, $p + 1, $len, true);
                    continue;
                }
                if ($next === 0x50 || $next === 0x58 || $next === 0x5E || $next === 0x5F) {
                    $i = self::scanStringEscapeEnd($slice, $p + 1, $len, false);
                    continue;
                }
                if ($next >= 0x20 && $next <= 0x2F) {
                    $interStart = $p;
                    $j = $p + 1;
                    while ($j < $len) {
                        $nb = ord($slice[$j]);
                        if (($nb >= 0x20 && $nb <= 0x2F) || self::isVt500IgnoredControl($nb)) {
                            $j++;
                        } else {
                            break;
                        }
                    }
                    $finalPos = -1;
                    if ($j < $len && ord($slice[$j]) >= 0x30 && ord($slice[$j]) <= 0x7E) {
                        $finalPos = $j;
                        $j++;
                    }
                    $hasNonSgrParams = true;
                    if ($stripNonSgrCsiParams) {
                        if ($finalPos !== -1) {
                            $out .= $slice[$finalPos];
                            $starts .= pack('N', $baseOffset + $finalPos);
                            $ends .= pack('N', $baseOffset + $finalPos + 1);
                        }
                    } else {
                        for ($k = $interStart; $k < $j; $k++) {
                            if (!self::isVt500IgnoredControl(ord($slice[$k]))) {
                                $out .= $slice[$k];
                                $starts .= pack('N', $baseOffset + $k);
                                $ends .= pack('N', $baseOffset + $k + 1);
                            }
                        }
                    }
                    $i = $j;
                    continue;
                }
                if ($next >= 0x30 && $next <= 0x7E) {
                    $out .= $slice[$p];
                    $starts .= pack('N', $baseOffset + $p);
                    $ends .= pack('N', $baseOffset + $p + 1);
                    $i = $p + 1;
                    continue;
                }
                $pendingBareEsc = true;
                $i = $p;
                continue;
            }

            if ($b < 0x20 || $b === 0x7F) {
                $pendingBareEsc = false;
                $out .= ' ';
                $starts .= pack('N', $baseOffset + $i);
                $ends .= pack('N', $baseOffset + $i + 1);
                $i++;
                continue;
            }

            if ($b === 0xC2 && $i + 1 < $len) {
                $next = ord($slice[$i + 1]);
                if ($next >= 0x80 && $next <= 0x9F) {
                    if ($next === 0x9D) {
                        $i = self::scanStringEscapeEnd($slice, $i + 2, $len, true);
                    } elseif ($next === 0x90 || $next === 0x98 || $next === 0x9E || $next === 0x9F) {
                        $i = self::scanStringEscapeEnd($slice, $i + 2, $len, false);
                    } else {
                        $pendingBareEsc = false;
                        $out .= ' ';
                        $starts .= pack('N', $baseOffset + $i);
                        $ends .= pack('N', $baseOffset + $i + 2);
                        $i += 2;
                    }
                    continue;
                }
            }

            if ($b === 0xE2 && $i + 2 < $len && ord($slice[$i + 1]) === 0x80) {
                $third = ord($slice[$i + 2]);
                if ($third === 0xA8 || $third === 0xA9) {
                    $pendingBareEsc = false;
                    $out .= ' ';
                    $starts .= pack('N', $baseOffset + $i);
                    $ends .= pack('N', $baseOffset + $i + 3);
                    $i += 3;
                    continue;
                }
            }

            if ($b >= 0xC2) {
                $utf8Len = self::validUtf8MultibyteLen($slice, $i, $len);
                if ($utf8Len > 0) {
                    $pendingBareEsc = false;
                    $out .= substr($slice, $i, $utf8Len);
                    for ($k = 0; $k < $utf8Len; $k++) {
                        $starts .= pack('N', $baseOffset + $i + $k);
                        $ends .= pack('N', $baseOffset + $i + $k + 1);
                    }
                    $i += $utf8Len;
                    continue;
                }
            }

            if ($b <= 0x9F) {
                if ($b === 0x9D) {
                    $i = self::scanStringEscapeEnd($slice, $i + 1, $len, true);
                } elseif ($b === 0x90 || $b === 0x98 || $b === 0x9E || $b === 0x9F) {
                    $i = self::scanStringEscapeEnd($slice, $i + 1, $len, false);
                } else {
                    $i++;
                }
                continue;
            }

            $out .= $slice[$i];
            $starts .= pack('N', $baseOffset + $i);
            $ends .= pack('N', $baseOffset + $i + 1);
            $i++;
        }

        return [
            'text'               => $out,
            'starts'             => $starts,
            'ends'               => $ends,
            'has_non_sgr_params' => $hasNonSgrParams,
        ];
    }

    private static function parseHexSlice(string $text, int $start, int $length): int
    {
        $end = $start + $length;
        if ($start < 0 || $end > strlen($text)) {
            return -1;
        }
        $slice = substr($text, $start, $length);
        if (!ctype_xdigit($slice)) {
            return -1;
        }

        return (int) hexdec($slice);
    }

    private static function isWordByte(int $ord): bool
    {
        return ($ord >= 0x30 && $ord <= 0x39)
            || ($ord >= 0x41 && $ord <= 0x5A)
            || ($ord >= 0x61 && $ord <= 0x7A)
            || $ord === 0x5F;
    }

    private static function isSecretStartBoundary(string $text, int $idx): bool
    {
        if ($idx <= 0) {
            return true;
        }
        $prev = ord($text[$idx - 1]);
        if (!self::isWordByte($prev)) {
            return true;
        }
        if ($idx >= 2 && $text[$idx - 2] === '\\' && in_array($prev, [0x6E, 0x72, 0x74, 0x62, 0x66, 0x76, 0x30], true)) {
            return true;
        }
        if ($idx >= 3 && $text[$idx - 3] === '%') {
            $cp = self::parseHexSlice($text, $idx - 2, 2);
            if ($cp >= 0 && ($cp <= 0x1F || $cp === 0x7F)) {
                return true;
            }
        }
        if ($idx >= 4 && $text[$idx - 4] === '\\' && ($text[$idx - 3] === 'x' || $text[$idx - 3] === 'X')) {
            $cp = self::parseHexSlice($text, $idx - 2, 2);
            if ($cp >= 0 && ($cp <= 0x1F || $cp === 0x7F)) {
                return true;
            }
        }
        if ($idx >= 6 && $text[$idx - 6] === '\\' && ($text[$idx - 5] === 'u' || $text[$idx - 5] === 'U')) {
            $cp = self::parseHexSlice($text, $idx - 4, 4);
            if ($cp >= 0 && ($cp <= 0x1F || $cp === 0x7F)) {
                return true;
            }
        }

        return false;
    }

    /**
     * @param array{text: string, starts: ?string, ends: ?string, base_offset: int} $state
     * @return array{state: array{text: string, starts: string, ends: string, base_offset: int}, changed: bool}
     */
    private static function decodeOnePass(array $state): array
    {
        $text = $state['text'];
        $startsBin = $state['starts'];
        $endsBin = $state['ends'];
        $baseOffset = $state['base_offset'];
        $len = strlen($text);

        $out = '';
        $outStarts = '';
        $outEnds = '';
        $changed = false;
        $i = 0;

        while ($i < $len) {
            $ch = $text[$i];

            if ($ch === '\\') {
                $j = $i;
                while ($j < $len && $text[$j] === '\\') {
                    $j++;
                }

                if ($j < $len) {
                    $next = $text[$j];
                    $runLen = $j - $i;
                    $decodedChar = null;
                    $escapeEnd = -1;

                    if ($next === '/') {
                        $decodedChar = '/';
                        $escapeEnd = $j;
                    } elseif (($runLen % 2) === 1 && in_array($next, ['n', 'r', 't', 'b', 'f', 'v', '0'], true)) {
                        $decodedChar = ' ';
                        $escapeEnd = $j;
                    } elseif (($next === 'x' || $next === 'X') && $j + 2 < $len) {
                        $cp = self::parseHexSlice($text, $j + 1, 2);
                        if ($cp >= 0x20 && $cp <= 0x7E) {
                            $decodedChar = chr($cp);
                            $escapeEnd = $j + 2;
                        } elseif ($cp >= 0x00 && ($cp <= 0x1F || $cp === 0x7F)) {
                            $decodedChar = ' ';
                            $escapeEnd = $j + 2;
                        }
                    } elseif (($next === 'u' || $next === 'U') && $j + 2 < $len && $text[$j + 1] === '{') {
                        $closeIdx = -1;
                        $limit = min($len - 1, $j + 8);
                        for ($k = $j + 2; $k <= $limit; $k++) {
                            if ($text[$k] === '}') {
                                $closeIdx = $k;
                                break;
                            }
                        }
                        $hexLen = $closeIdx - ($j + 2);
                        if ($closeIdx !== -1 && $hexLen >= 1 && $hexLen <= 6) {
                            $cp = self::parseHexSlice($text, $j + 2, $hexLen);
                            if ($cp >= 0x20 && $cp <= 0x7E) {
                                $decodedChar = chr($cp);
                                $escapeEnd = $closeIdx;
                            } elseif ($cp >= 0x00 && ($cp <= 0x1F || $cp === 0x7F)) {
                                $decodedChar = ' ';
                                $escapeEnd = $closeIdx;
                            }
                        }
                    } elseif (($next === 'u' || $next === 'U') && $j + 4 < $len) {
                        $cp = self::parseHexSlice($text, $j + 1, 4);
                        if ($cp >= 0x20 && $cp <= 0x7E) {
                            $decodedChar = chr($cp);
                            $escapeEnd = $j + 4;
                        } elseif ($cp >= 0x00 && ($cp <= 0x1F || $cp === 0x7F)) {
                            $decodedChar = ' ';
                            $escapeEnd = $j + 4;
                        }
                    }

                    if ($decodedChar !== null) {
                        $out .= $decodedChar;
                        if ($startsBin !== null && $endsBin !== null) {
                            $outStarts .= substr($startsBin, $i * 4, 4);
                            $outEnds .= substr($endsBin, $escapeEnd * 4, 4);
                        } else {
                            $outStarts .= pack('N', $baseOffset + $i);
                            $outEnds .= pack('N', $baseOffset + $escapeEnd + 1);
                        }
                        $changed = true;
                        $i = $escapeEnd + 1;
                        continue;
                    }
                }

                $bsLen = $j - $i;
                $out .= substr($text, $i, $bsLen);
                if ($startsBin !== null && $endsBin !== null) {
                    $outStarts .= substr($startsBin, $i * 4, $bsLen * 4);
                    $outEnds .= substr($endsBin, $i * 4, $bsLen * 4);
                } else {
                    for ($k = $i; $k < $j; $k++) {
                        $outStarts .= pack('N', $baseOffset + $k);
                        $outEnds .= pack('N', $baseOffset + $k + 1);
                    }
                }
                $i = $j;
                continue;
            }

            if ($ch === '%' && $i + 2 < $len) {
                $cp = self::parseHexSlice($text, $i + 1, 2);
                if ($cp >= 0x20 && $cp <= 0x7E) {
                    $out .= chr($cp);
                    if ($startsBin !== null && $endsBin !== null) {
                        $outStarts .= substr($startsBin, $i * 4, 4);
                        $outEnds .= substr($endsBin, ($i + 2) * 4, 4);
                    } else {
                        $outStarts .= pack('N', $baseOffset + $i);
                        $outEnds .= pack('N', $baseOffset + $i + 3);
                    }
                    $changed = true;
                    $i += 3;
                    continue;
                }
                if ($cp >= 0x00 && ($cp <= 0x1F || $cp === 0x7F)) {
                    $out .= ' ';
                    if ($startsBin !== null && $endsBin !== null) {
                        $outStarts .= substr($startsBin, $i * 4, 4);
                        $outEnds .= substr($endsBin, ($i + 2) * 4, 4);
                    } else {
                        $outStarts .= pack('N', $baseOffset + $i);
                        $outEnds .= pack('N', $baseOffset + $i + 3);
                    }
                    $changed = true;
                    $i += 3;
                    continue;
                }
            }

            $runStart = $i;
            $i++;
            while ($i < $len && $text[$i] !== '\\' && $text[$i] !== '%') {
                $i++;
            }
            $runLen = $i - $runStart;
            $out .= substr($text, $runStart, $runLen);
            if ($startsBin !== null && $endsBin !== null) {
                $outStarts .= substr($startsBin, $runStart * 4, $runLen * 4);
                $outEnds .= substr($endsBin, $runStart * 4, $runLen * 4);
            } else {
                for ($k = $runStart; $k < $i; $k++) {
                    $outStarts .= pack('N', $baseOffset + $k);
                    $outEnds .= pack('N', $baseOffset + $k + 1);
                }
            }
        }

        return [
            'state' => [
                'text'        => $out,
                'starts'      => $outStarts,
                'ends'        => $outEnds,
                'base_offset' => 0,
            ],
            'changed' => $changed,
        ];
    }

    /**
     * @param list<array{0: int, 1: int}> $spans
     */
    private static function pushMappedSpan(
        int $offset,
        int $endOffset,
        ?string $startsBin,
        ?string $endsBin,
        int $baseOffset,
        array &$spans
    ): void {
        if ($endOffset < $offset) {
            return;
        }
        $spanStart = $startsBin !== null ? self::u32At($startsBin, $offset) : ($baseOffset + $offset);
        $spanEnd = $endsBin !== null ? self::u32At($endsBin, $endOffset) : ($baseOffset + $endOffset + 1);
        if ($spanEnd > $spanStart && $spanStart >= 0) {
            $spans[] = [$spanStart, $spanEnd];
        }
    }

    /**
     * @param list<array{0: int, 1: int}> $spans
     */
    private static function collectSubstringSpans(
        string $haystack,
        string $needle,
        bool $caseInsensitive,
        ?string $startsBin,
        ?string $endsBin,
        int $baseOffset,
        array &$spans
    ): void {
        $needleLen = strlen($needle);
        $hayLen = strlen($haystack);
        if ($needleLen === 0 || $needleLen > $hayLen) {
            return;
        }

        $searchHay = $caseInsensitive ? strtolower($haystack) : $haystack;
        $searchNeedle = $caseInsensitive ? strtolower($needle) : $needle;
        $pos = 0;

        while ($pos <= $hayLen - $needleLen) {
            $idx = strpos($searchHay, $searchNeedle, $pos);
            if ($idx === false) {
                break;
            }
            self::pushMappedSpan($idx, $idx + $needleLen - 1, $startsBin, $endsBin, $baseOffset, $spans);
            $pos = $idx + $needleLen;
        }
    }

    private static function precededByAuthScheme(string $text, int $offset): bool
    {
        foreach (['hmac-sha256', 'bearer', 'basic', 'token', 'digest'] as $scheme) {
            $sLen = strlen($scheme);
            if ($offset >= $sLen && strtolower(substr($text, $offset - $sLen, $sLen)) === $scheme) {
                return true;
            }
        }

        return false;
    }

    /**
     * Strict allowlist: return true ONLY when the auth scheme at $offset is immediately preceded
     * by a `WWW-Authenticate:` or `Proxy-Authenticate:` response challenge header name.
     */
    private static function precededByAuthenticateChallengeHeader(string $text, int $offset): bool
    {
        $p = $offset - 1;
        while ($p >= 0 && ($text[$p] === ' ' || $text[$p] === "\t")) {
            $p--;
        }
        if ($p >= 0 && ($text[$p] === '"' || $text[$p] === "'")) {
            $p--;
            if ($p >= 0 && $text[$p] === '\\') {
                $p--;
            }
            while ($p >= 0 && ($text[$p] === ' ' || $text[$p] === "\t")) {
                $p--;
            }
        }
        if ($p < 0 || $text[$p] !== ':') {
            return false;
        }
        $p--;
        while ($p >= 0 && ($text[$p] === ' ' || $text[$p] === "\t")) {
            $p--;
        }
        if ($p >= 0 && ($text[$p] === '"' || $text[$p] === "'")) {
            $p--;
            if ($p >= 0 && $text[$p] === '\\') {
                $p--;
            }
        }
        $wordEnd = $p + 1;
        while ($p >= 0 && (self::isWordByte(ord($text[$p])) || $text[$p] === '-')) {
            $p--;
        }
        $headerName = strtolower(substr($text, $p + 1, $wordEnd - ($p + 1)));

        return $headerName === 'www-authenticate' || $headerName === 'proxy-authenticate';
    }

    private static function quotedEscapeLen(string $text, int $pos, int $len): int
    {
        if ($pos + 1 >= $len || $text[$pos] !== '\\') {
            return 0;
        }
        $next = $text[$pos + 1];
        if ($next === '\\' || $next === '"' || $next === "'" || $next === '/') {
            return 2;
        }
        if (($next === 'x' || $next === 'X') && $pos + 3 < $len && ctype_xdigit(substr($text, $pos + 2, 2))) {
            return 4;
        }
        if (($next === 'u' || $next === 'U') && $pos + 3 < $len && $text[$pos + 2] === '{') {
            $limit = min($len - 1, $pos + 9);
            for ($k = $pos + 3; $k <= $limit; $k++) {
                if ($text[$k] === '}') {
                    $hexLen = $k - ($pos + 3);
                    if ($hexLen >= 1 && $hexLen <= 6 && ctype_xdigit(substr($text, $pos + 3, $hexLen))) {
                        return $k - $pos + 1;
                    }

                    return 0;
                }
            }

            return 0;
        }
        if (($next === 'u' || $next === 'U') && $pos + 5 < $len && ctype_xdigit(substr($text, $pos + 2, 4))) {
            return 6;
        }

        return 0;
    }

    /**
     * Parse an optional quote opener at `$pos` (`"`, `'`, or backslash-escaped `\"`, `\\"`, `\\\"`, ...).
     *
     * @return array{quote:string, bs:int, len:int}
     */
    private static function matchQuoteOpener(string $text, int $pos, int $len): array
    {
        if ($pos >= $len) {
            return ['quote' => '', 'bs' => 0, 'len' => 0];
        }
        $c = $text[$pos];
        if ($c === '"' || $c === "'") {
            return ['quote' => $c, 'bs' => 0, 'len' => 1];
        }
        if ($c === '\\') {
            $p = $pos;
            while ($p < $len && $text[$p] === '\\') {
                $p++;
            }
            $bs = $p - $pos;
            if ($bs > 0 && $p < $len && ($text[$p] === '"' || $text[$p] === "'")) {
                return ['quote' => $text[$p], 'bs' => $bs, 'len' => $bs + 1];
            }
        }

        return ['quote' => '', 'bs' => 0, 'len' => 0];
    }

    /**
     * Scan auth scheme tokens (`HMAC-SHA256`, `Bearer`, `Basic`, `Token`) in strict O(N) time.
     *
     * Uses a monotonic `$lastNonSepInToken` high-water mark so pathological inputs like
     * `str_repeat('Bearer:', 50000)` execute in a single O(N) pass while still catching
     * trailing tokens (`str_repeat('Bearer:', 50000) . ' REALTOKEN99'`).
     *
     * @param list<array{0: int, 1: int}> $spans
     */
    private static function collectAuthSpans(
        string $text,
        ?string $startsBin,
        ?string $endsBin,
        int $baseOffset,
        array &$spans
    ): bool {
        $count = preg_match_all('/HMAC-SHA256|Bearer|Basic|Token|Digest/i', $text, $matches, PREG_OFFSET_CAPTURE);
        if ($count === false) {
            return false;
        }
        if ($count === 0) {
            return true;
        }

        $len = strlen($text);
        $lastNonSepInToken = -1;

        foreach ($matches[0] as $match) {
            $scheme = $match[0];
            $offset = $match[1];
            $schemeLen = strlen($scheme);
            $schemeEnd = $offset + $schemeLen;

            // O(1) high-water skip: if a prior auth token already covered past $schemeEnd with a
            // non-separator byte after $schemeEnd, any token starting here is strictly contained in it.
            if ($schemeEnd <= $lastNonSepInToken) {
                continue;
            }

            if (!self::isSecretStartBoundary($text, $offset) && !self::precededByAuthScheme($text, $offset)) {
                continue;
            }

            $inChallengeHeader = self::precededByAuthenticateChallengeHeader($text, $offset);
            $schemeOpenQuote = '';
            $schemeBsCount = 0;
            if ($offset > 0 && ($text[$offset - 1] === '"' || $text[$offset - 1] === "'")) {
                $schemeOpenQuote = $text[$offset - 1];
                $bsCount = 0;
                $bsPos = $offset - 2;
                while ($bsPos >= 0 && $text[$bsPos] === '\\') {
                    $bsCount++;
                    $bsPos--;
                }
                // Even backslash count means literal escaped backslashes before an unescaped quote
                $schemeBsCount = (($bsCount & 1) === 1) ? $bsCount : 0;
            }
            $pos = $schemeEnd;

            // Handle quoted repeated scheme names such as: Bearer "Bearer" REALTOKEN99 or "Basic" id="SECRET99"
            if ($schemeOpenQuote !== '') {
                if ($schemeBsCount > 0) {
                    $closeMatch = self::matchQuoteOpener($text, $pos, $len);
                    if ($closeMatch['quote'] === $schemeOpenQuote && $closeMatch['bs'] === $schemeBsCount) {
                        $pos += $closeMatch['len'];
                        $schemeOpenQuote = '';
                        $schemeBsCount = 0;
                    }
                } elseif ($pos < $len && $text[$pos] === $schemeOpenQuote) {
                    $pos++;
                    $schemeOpenQuote = '';
                    $schemeBsCount = 0;
                }
            }

            // Forward-only loop past separators, empty/whitespace-only quotes, and comma-separated RFC 9110 auth-params (strictly O(N))
            $afterComma = false;
            $isDigestScheme = (strtolower($scheme) === 'digest');
            while (true) {
                $sepStart = $pos;
                $hasNonWsSep = false;
                while ($pos < $len) {
                    $c = $text[$pos];
                    if ($c === ' ' || $c === "\t") {
                        $pos++;
                    } elseif ($afterComma && ($c === ',' || $c === ';')) {
                        $pos++;
                    } elseif (!$afterComma && ($c === '=' || $c === '+' || $c === ':')) {
                        $hasNonWsSep = true;
                        $pos++;
                    } else {
                        break;
                    }
                }
                if ((!$afterComma && $pos === $sepStart) || $pos >= $len) {
                    break;
                }

                // Optional opening quote (", ', \", \', \\\", ...)
                $directQ = self::matchQuoteOpener($text, $pos, $len);
                $quoteChar = $directQ['quote'];
                $quoteBs = $directQ['bs'];
                $escapedQuote = $quoteBs > 0;
                $pos += $directQ['len'];

                // Inside quotes, skip leading spaces/tabs so `Bearer "   REALTOKEN99"` and `Bearer "   " REALTOKEN99` work
                if ($quoteChar !== '') {
                    while ($pos < $len && ($text[$pos] === ' ' || $text[$pos] === "\t")) {
                        $pos++;
                    }
                }

                $tokStart = $pos;
                if (substr($text, $tokStart, 10) === self::REDACTED) {
                    $afterRedactedPos = $tokStart + 10;
                    if ($quoteChar !== '') {
                        $afterQ = $escapedQuote ? self::matchQuoteOpener($text, $afterRedactedPos, $len) : ['quote' => '', 'bs' => 0, 'len' => 0];
                        $afterIsDelim = $afterRedactedPos >= $len
                            || ord($text[$afterRedactedPos]) < 0x20
                            || ord($text[$afterRedactedPos]) >= 0x7F
                            || (!$escapedQuote && $text[$afterRedactedPos] === $quoteChar)
                            || ($escapedQuote && $afterQ['quote'] === $quoteChar && $afterQ['bs'] === $quoteBs);
                    } else {
                        $afterIsDelim = $afterRedactedPos >= $len
                            || ord($text[$afterRedactedPos]) <= 0x20
                            || ord($text[$afterRedactedPos]) >= 0x7F
                            || str_contains(',}];"\'\\', $text[$afterRedactedPos]);
                    }
                    if ($afterIsDelim) {
                        $pos = $afterRedactedPos;
                        if ($quoteChar !== '') {
                            if ($escapedQuote) {
                                $afterClose = self::matchQuoteOpener($text, $pos, $len);
                                if ($afterClose['quote'] === $quoteChar && $afterClose['bs'] === $quoteBs) {
                                    $pos += $afterClose['len'];
                                }
                            } elseif ($pos < $len && $text[$pos] === $quoteChar) {
                                $pos++;
                            }
                        }
                        if ($pos - 1 > $lastNonSepInToken) {
                            $lastNonSepInToken = $pos - 1;
                        }
                        // Continue over trailing , / ; / BWS auth-params after [REDACTED]
                        $sepPeek = $pos;
                        while ($sepPeek < $len && ($text[$sepPeek] === ' ' || $text[$sepPeek] === "\t")) {
                            $sepPeek++;
                        }
                        if ($sepPeek < $len && ($text[$sepPeek] === ',' || $text[$sepPeek] === ';')) {
                            $pos = $sepPeek + 1;
                            $afterComma = true;
                            continue;
                        }
                        if ($sepPeek > $pos && $sepPeek < $len) {
                            $nextOrd = ord($text[$sepPeek]);
                            if ($nextOrd >= 0x21 && $nextOrd <= 0x7E && !str_contains('}];"\'\\', $text[$sepPeek])) {
                                $pos = $sepPeek;
                                $afterComma = true;
                                continue;
                            }
                        }
                        break;
                    }
                    // Attacker glued a real token directly onto "[REDACTED]" (e.g. `Bearer [REDACTED]SECRET99`)
                    $pos = $afterRedactedPos;
                }
                $tokLastNonSep = -1;
                while ($pos < $len) {
                    $c = $text[$pos];
                    $ord = ord($c);
                    if ($quoteChar !== '') {
                        // Inside a quoted auth token, do NOT break on space, `,`, `;`, `}`, or `]`
                        if (($ord < 0x20 && $c !== "\t") || $ord >= 0x7F || $c === "\r" || $c === "\n") {
                            break;
                        }
                        if ($escapedQuote && $c === '\\') {
                            $bsEnd = $pos;
                            while ($bsEnd < $len && $text[$bsEnd] === '\\') {
                                $bsEnd++;
                            }
                            $runBs = $bsEnd - $pos;
                            if ($runBs === $quoteBs && $bsEnd < $len && $text[$bsEnd] === $quoteChar) {
                                break;
                            }
                            if (
                                $schemeOpenQuote !== ''
                                && $schemeBsCount > 0
                                && $runBs === $schemeBsCount
                                && $bsEnd < $len
                                && $text[$bsEnd] === $schemeOpenQuote
                            ) {
                                break;
                            }
                            if (($runBs & 1) === 0) {
                                $tokLastNonSep = $bsEnd - 1;
                                $pos = $bsEnd;
                                continue;
                            }
                            $escAdv = self::quotedEscapeLen($text, $bsEnd - 1, $len);
                            if ($escAdv > 0) {
                                $tokLastNonSep = ($bsEnd - 1) + $escAdv - 1;
                                $pos = ($bsEnd - 1) + $escAdv;
                                continue;
                            }
                            if ($runBs > 1) {
                                $tokLastNonSep = $bsEnd - 2;
                                $pos = $bsEnd - 1;
                            }
                            break;
                        }
                        if (!$escapedQuote && $c === $quoteChar) {
                            break;
                        }
                        if ($c === '\\') {
                            $bsEnd = $pos;
                            while ($bsEnd < $len && $text[$bsEnd] === '\\') {
                                $bsEnd++;
                            }
                            $runBs = $bsEnd - $pos;
                            if (($runBs & 1) === 0) {
                                $tokLastNonSep = $bsEnd - 1;
                                $pos = $bsEnd;
                                continue;
                            }
                            $escAdv = self::quotedEscapeLen($text, $bsEnd - 1, $len);
                            if ($escAdv > 0) {
                                $tokLastNonSep = ($bsEnd - 1) + $escAdv - 1;
                                $pos = ($bsEnd - 1) + $escAdv;
                                continue;
                            }
                            if ($runBs > 1) {
                                $tokLastNonSep = $bsEnd - 2;
                                $pos = $bsEnd - 1;
                            }
                            break;
                        }
                        if ($c !== ' ' && $c !== "\t" && $c !== '=' && $c !== '+' && $c !== ':') {
                            $tokLastNonSep = $pos;
                        }
                        $pos++;
                        continue;
                    }
                    if ($ord <= 0x20 || $ord >= 0x7F) {
                        break;
                    }
                    if ($c === ',' || $c === '}' || $c === ']' || $c === ';' || $c === '"' || $c === "'" || $c === '\\') {
                        break;
                    }
                    if ($c !== '=' && $c !== '+' && $c !== ':') {
                        $tokLastNonSep = $pos;
                    }
                    $pos++;
                }

                $tokLen = $pos - $tokStart;
                if ($tokLen === 0) {
                    // Consume empty or whitespace-only quote pair and continue scanning forward (e.g. Bearer "" "" REALTOKEN99)
                    if ($quoteChar !== '') {
                        if ($escapedQuote) {
                            $emptyClose = self::matchQuoteOpener($text, $pos, $len);
                            if ($emptyClose['quote'] === $quoteChar && $emptyClose['bs'] === $quoteBs) {
                                $pos += $emptyClose['len'];
                                continue;
                            }
                        } elseif ($pos < $len && $text[$pos] === $quoteChar) {
                            $pos++;
                            continue;
                        }
                    }
                    break;
                }

                $tok = substr($text, $tokStart, $tokLen);
                if ($tok === self::REDACTED) {
                    $sepPeek = $pos;
                    while ($sepPeek < $len && ($text[$sepPeek] === ' ' || $text[$sepPeek] === "\t")) {
                        $sepPeek++;
                    }
                    if ($sepPeek < $len && ($text[$sepPeek] === ',' || $text[$sepPeek] === ';')) {
                        $pos = $sepPeek + 1;
                        $afterComma = true;
                        continue;
                    }
                    if ($sepPeek > $pos && $sepPeek < $len) {
                        $nextOrd = ord($text[$sepPeek]);
                        if ($nextOrd >= 0x21 && $nextOrd <= 0x7E && !str_contains('}];"\'\\', $text[$sepPeek])) {
                            $pos = $sepPeek;
                            $afterComma = true;
                            continue;
                        }
                    }
                    break;
                }

                // Check for RFC 9110 auth-param `name [BWS]=[BWS] value` following an unquoted token.
                // Preserve ONLY valid quoted challenge params inside WWW-Authenticate / Proxy-Authenticate;
                // otherwise consume and redact the full `name [BWS]=[BWS] value` span and continue over comma-separated params.
                $wasAuthParam = false;
                $skippedAllowedChallengeParam = false;
                if ($quoteChar === '') {
                    $paramNameEq = null;
                    $afterEqPos = -1;
                    $hadBwsBeforeEq = false;
                    if (str_ends_with($tok, '=')) {
                        $paramNameEq = $tok;
                        $afterEqPos = $pos;
                        $wasAuthParam = true;
                    } elseif (str_contains($tok, '=')) {
                        $wasAuthParam = true;
                    } else {
                        $peek = $pos;
                        while ($peek < $len && ($text[$peek] === ' ' || $text[$peek] === "\t")) {
                            $peek++;
                        }
                        if ($peek < $len && $text[$peek] === '=') {
                            $paramNameEq = $tok . '=';
                            $afterEqPos = $peek + 1;
                            $hadBwsBeforeEq = true;
                            $wasAuthParam = true;
                        }
                    }

                    if ($paramNameEq !== null && $afterEqPos >= 0) {
                        $valPos = $afterEqPos;
                        $hadExtraEquals = false;
                        while ($valPos < $len) {
                            $vc = $text[$valPos];
                            if ($vc === ' ' || $vc === "\t") {
                                $valPos++;
                            } elseif ($vc === '=') {
                                $hadExtraEquals = true;
                                $valPos++;
                            } else {
                                break;
                            }
                        }

                        $qMatch = self::matchQuoteOpener($text, $valPos, $len);
                        $valQuoteChar = $qMatch['quote'];
                        $valBsCount = $qMatch['bs'];
                        $valEscQuote = $valBsCount > 0;

                        $isOuterCloseQuote = $valQuoteChar !== ''
                            && $schemeOpenQuote !== ''
                            && $valQuoteChar === $schemeOpenQuote
                            && $valBsCount === $schemeBsCount;

                        if ($valQuoteChar !== '' && !$isOuterCloseQuote) {
                            $isAllowedChallengeParam = $inChallengeHeader
                                && !$hasNonWsSep
                                && !$hadExtraEquals
                                && $valQuoteChar === '"'
                                && !$valEscQuote
                                && preg_match(self::CHALLENGE_PARAM_RE, $paramNameEq) === 1;

                            $pos = $valPos + $qMatch['len'];
                            while ($pos < $len) {
                                $vc = $text[$pos];
                                $vOrd = ord($vc);
                                if (($vOrd < 0x20 && $vc !== "\t") || $vOrd >= 0x7F || $vc === "\r" || $vc === "\n") {
                                    break;
                                }
                                if ($valEscQuote && $vc === '\\') {
                                    $bsEnd = $pos;
                                    while ($bsEnd < $len && $text[$bsEnd] === '\\') {
                                        $bsEnd++;
                                    }
                                    $runBs = $bsEnd - $pos;
                                    if ($runBs === $valBsCount && $bsEnd < $len && $text[$bsEnd] === $valQuoteChar) {
                                        $pos = $bsEnd + 1;
                                        break;
                                    }
                                    if (
                                        $schemeOpenQuote !== ''
                                        && $schemeBsCount > 0
                                        && $runBs === $schemeBsCount
                                        && $bsEnd < $len
                                        && $text[$bsEnd] === $schemeOpenQuote
                                    ) {
                                        break;
                                    }
                                    if (($runBs & 1) === 0) {
                                        $tokLastNonSep = $bsEnd - 1;
                                        $pos = $bsEnd;
                                        continue;
                                    }
                                    $escAdv = self::quotedEscapeLen($text, $bsEnd - 1, $len);
                                    if ($escAdv > 0) {
                                        $tokLastNonSep = ($bsEnd - 1) + $escAdv - 1;
                                        $pos = ($bsEnd - 1) + $escAdv;
                                        continue;
                                    }
                                    if ($runBs > 1) {
                                        $tokLastNonSep = $bsEnd - 2;
                                        $pos = $bsEnd - 1;
                                    }
                                    break;
                                }
                                if (!$valEscQuote && $vc === $valQuoteChar) {
                                    $pos++;
                                    break;
                                }
                                if ($vc === '\\') {
                                    $bsEnd = $pos;
                                    while ($bsEnd < $len && $text[$bsEnd] === '\\') {
                                        $bsEnd++;
                                    }
                                    $runBs = $bsEnd - $pos;
                                    if (($runBs & 1) === 0) {
                                        $tokLastNonSep = $bsEnd - 1;
                                        $pos = $bsEnd;
                                        continue;
                                    }
                                    $escAdv = self::quotedEscapeLen($text, $bsEnd - 1, $len);
                                    if ($escAdv > 0) {
                                        $tokLastNonSep = ($bsEnd - 1) + $escAdv - 1;
                                        $pos = ($bsEnd - 1) + $escAdv;
                                        continue;
                                    }
                                    if ($runBs > 1) {
                                        $tokLastNonSep = $bsEnd - 2;
                                        $pos = $bsEnd - 1;
                                    }
                                    break;
                                }
                                if ($vc !== ' ' && $vc !== "\t" && $vc !== '=' && $vc !== '+' && $vc !== ':') {
                                    $tokLastNonSep = $pos;
                                }
                                $pos++;
                            }

                            if ($isAllowedChallengeParam) {
                                $skippedAllowedChallengeParam = true;
                            }
                        } elseif ($valQuoteChar === '' && $valPos < $len && ($hadBwsBeforeEq || $hadExtraEquals || $valPos > $afterEqPos)) {
                            $vOrd0 = ord($text[$valPos]);
                            $vc0 = $text[$valPos];
                            if ($vOrd0 > 0x20 && $vOrd0 < 0x7F && !str_contains(',}];"\'\\', $vc0)) {
                                $pos = $valPos;
                                while ($pos < $len) {
                                    $vc = $text[$pos];
                                    $vOrd = ord($vc);
                                    if ($vOrd <= 0x20 || $vOrd >= 0x7F || str_contains(',}];"\'\\', $vc)) {
                                        break;
                                    }
                                    if ($vc !== '=' && $vc !== '+' && $vc !== ':') {
                                        $tokLastNonSep = $pos;
                                    }
                                    $pos++;
                                }
                            }
                        }
                    }
                }

                // After a comma in an auth-param list, ignore trailing non-param prose (zero false positives)
                if ($afterComma && !$wasAuthParam) {
                    break;
                }

                if ($tokLastNonSep > $lastNonSepInToken) {
                    $lastNonSepInToken = $tokLastNonSep;
                }
                if (!$skippedAllowedChallengeParam) {
                    self::pushMappedSpan($tokStart, $pos - 1, $startsBin, $endsBin, $baseOffset, $spans);
                }

                // Continue looping over ',', ';', or BWS-separated RFC 9110 auth-params (including post-obs-fold whitespace)
                if ($wasAuthParam || $isDigestScheme) {
                    $sepPeek = $pos;
                    while ($sepPeek < $len && ($text[$sepPeek] === ' ' || $text[$sepPeek] === "\t")) {
                        $sepPeek++;
                    }
                    if ($sepPeek < $len && ($text[$sepPeek] === ',' || $text[$sepPeek] === ';')) {
                        $pos = $sepPeek + 1;
                        $afterComma = true;
                        continue;
                    }
                    if ($sepPeek > $pos && $sepPeek < $len) {
                        $nextOrd = ord($text[$sepPeek]);
                        if ($nextOrd >= 0x21 && $nextOrd <= 0x7E && !str_contains('}];"\'\\', $text[$sepPeek])) {
                            $pos = $sepPeek;
                            $afterComma = true;
                            continue;
                        }
                    }
                }
                break;
            }
        }

        return true;
    }

    /**
     * @param list<string> $sortedSecrets
     * @param list<array{0: int, 1: int}> $spans
     */
    private static function collectRedactionSpans(
        string $text,
        ?string $startsBin,
        ?string $endsBin,
        int $baseOffset,
        array $sortedSecrets,
        array &$spans
    ): bool {
        foreach ($sortedSecrets as $secret) {
            self::collectSubstringSpans($text, $secret, false, $startsBin, $endsBin, $baseOffset, $spans);
            if (str_contains($secret, '/')) {
                self::collectSubstringSpans($text, str_replace('/', '\\/', $secret), false, $startsBin, $endsBin, $baseOffset, $spans);
            }
            $urlEncoded = rawurlencode($secret);
            if ($urlEncoded !== $secret) {
                self::collectSubstringSpans($text, $urlEncoded, true, $startsBin, $endsBin, $baseOffset, $spans);
            }
            if (strlen($secret) >= 8) {
                self::collectSubstringSpans($text, base64_encode($secret), false, $startsBin, $endsBin, $baseOffset, $spans);
            }
        }

        if (!self::collectAuthSpans($text, $startsBin, $endsBin, $baseOffset, $spans)) {
            return false;
        }

        // X-Webhook-Signature header values (raw header or JSON-keyed)
        $whHeaderCount = preg_match_all(
            '/(?<![A-Za-z0-9_-])X-Webhook-Signature(?:\\\\?["\'])?[ \t]*+[:=]++[ \t]*+(?:\\\\?["\'])?([^\r\n"\'\\\\]{1,512})/i',
            $text,
            $whHeaderMatches,
            PREG_OFFSET_CAPTURE,
        );
        if ($whHeaderCount === false) {
            return false;
        }
        if ($whHeaderCount > 0) {
            foreach ($whHeaderMatches[1] as $match) {
                $val = $match[0];
                $offset = $match[1];
                if ($val !== self::REDACTED) {
                    self::pushMappedSpan($offset, $offset + strlen($val) - 1, $startsBin, $endsBin, $baseOffset, $spans);
                }
            }
        }

        // Full t=...,v1=... signature strings
        $whValCount = preg_match_all(
            '/(?<![A-Za-z0-9_])t[=:]++[0-9]{1,19}(?:,[ \t]*+v[1-9][0-9]*+[=:]++(?:\\\\?["\'])?[0-9a-f]{16,128}(?:\\\\?["\'])?)+/i',
            $text,
            $whValMatches,
            PREG_OFFSET_CAPTURE,
        );
        if ($whValCount === false) {
            return false;
        }
        if ($whValCount > 0) {
            foreach ($whValMatches[0] as $match) {
                $val = $match[0];
                $offset = $match[1];
                self::pushMappedSpan($offset, $offset + strlen($val) - 1, $startsBin, $endsBin, $baseOffset, $spans);
            }
        }

        // Unquoted key v1=<hex> / v1 = <hex> / v1= "   <hex>" / v1="" <hex> / v1="\"" <hex> (possessive O(N), zero ReDoS)
        $v1UnquotedCount = preg_match_all(
            '/(?<![A-Za-z0-9_])v[1-9][0-9]*+[ \t]*+[=:]++(?:[ \t]++|\\\\*+["\'])*+([0-9a-f]{16,128})(?![0-9a-fA-F_])/i',
            $text,
            $v1UnquotedMatches,
            PREG_OFFSET_CAPTURE,
        );
        if ($v1UnquotedCount === false) {
            return false;
        }
        if ($v1UnquotedCount > 0) {
            foreach ($v1UnquotedMatches[1] as $match) {
                $val = $match[0];
                $offset = $match[1];
                self::pushMappedSpan($offset, $offset + strlen($val) - 1, $startsBin, $endsBin, $baseOffset, $spans);
            }
        }

        // Quote-matched JSON / dict key {"v1":"<hex>"} / {\"v1\":\"<hex>\"} / {\\\"v1\\\":\\\"<hex>\\\"} (possessive O(N), zero ReDoS)
        $v1QuotedCount = preg_match_all(
            '/(?<!\\\\)(?:(?<v1q>(?:\\\\\\\\)*+\\\\["\'])v[1-9][0-9]*+\k<v1q>|(?:\\\\\\\\)*+(?<v1u>["\'])v[1-9][0-9]*+\k<v1u>)[ \t]*+[=:]++(?:[ \t]++|\\\\*+["\'])*+(?<hex>[0-9a-f]{16,128})(?![0-9a-fA-F_])/i',
            $text,
            $v1QuotedMatches,
            PREG_OFFSET_CAPTURE,
        );
        if ($v1QuotedCount === false) {
            return false;
        }
        if ($v1QuotedCount > 0) {
            foreach ($v1QuotedMatches['hex'] as $match) {
                $val = $match[0];
                $offset = $match[1];
                self::pushMappedSpan($offset, $offset + strlen($val) - 1, $startsBin, $endsBin, $baseOffset, $spans);
            }
        }

        // Paymos prefixed tokens (sk_*, pk_*, rk_*, rs_*, whsec_*, wgt_*) preserving already-masked public keys
        $tokenCount = preg_match_all(
            '/(?:(?:pk|rk|sk|rs)_(?:live|test)_|whsec_|wgt_)[^\s,"\'}\];\\\\<>]+/i',
            $text,
            $tokenMatches,
            PREG_OFFSET_CAPTURE,
        );
        if ($tokenCount === false) {
            return false;
        }
        if ($tokenCount > 0) {
            foreach ($tokenMatches[0] as $match) {
                $val = $match[0];
                $offset = $match[1];
                if (!self::isSecretStartBoundary($text, $offset)) {
                    continue;
                }
                if (preg_match(self::MASKED_PK_RE, $val) === 1) {
                    continue;
                }
                self::pushMappedSpan($offset, $offset + strlen($val) - 1, $startsBin, $endsBin, $baseOffset, $spans);
            }
        }

        // Embedded URL userinfo credentials
        $urlUserCount = preg_match_all(
            '/https?:\/\/([^\/\s@:]+:[^\/\s@]+)@/i',
            $text,
            $urlUserMatches,
            PREG_OFFSET_CAPTURE,
        );
        if ($urlUserCount === false) {
            return false;
        }
        if ($urlUserCount > 0) {
            foreach ($urlUserMatches[1] as $match) {
                $val = $match[0];
                $offset = $match[1];
                self::pushMappedSpan($offset, $offset + strlen($val) - 1, $startsBin, $endsBin, $baseOffset, $spans);
            }
        }

        return true;
    }

    /**
     * @param list<string> $sortedSecrets
     * @param list<array{0: int, 1: int}> $spans
     */
    private static function scanDecodesOnly(
        string $text,
        ?string $startsBin,
        ?string $endsBin,
        int $baseOffset,
        array $sortedSecrets,
        array &$spans,
        bool &$exceededDepth
    ): bool {
        if (!str_contains($text, '\\') && !str_contains($text, '%')) {
            return true;
        }

        $current = [
            'text'        => $text,
            'starts'      => $startsBin,
            'ends'        => $endsBin,
            'base_offset' => $baseOffset,
        ];

        for ($pass = 0; $pass < self::MAX_DECODE_PASSES; $pass++) {
            $decoded = self::decodeOnePass($current);
            if (!$decoded['changed']) {
                return true;
            }
            $current = $decoded['state'];
            if (!self::collectRedactionSpans(
                $current['text'],
                $current['starts'],
                $current['ends'],
                0,
                $sortedSecrets,
                $spans,
            )) {
                return false;
            }
        }

        // Probe one extra pass to detect >6-pass nested escape evasion and fail closed
        if (str_contains($current['text'], '\\') || str_contains($current['text'], '%')) {
            $probe = self::decodeOnePass($current);
            if ($probe['changed']) {
                $exceededDepth = true;
            }
        }

        return true;
    }

    /**
     * @param list<string> $sortedSecrets
     * @param list<array{0: int, 1: int}> $cleanSpans
     */
    private static function scanDecodeClusters(
        string $clean,
        array $sortedSecrets,
        int $maxSecretLen,
        array &$cleanSpans,
        bool &$exceededDepth
    ): bool {
        if (!str_contains($clean, '\\') && !str_contains($clean, '%')) {
            return true;
        }

        $cleanLen = strlen($clean);
        if ($cleanLen <= 65536) {
            return self::scanDecodesOnly($clean, null, null, 0, $sortedSecrets, $cleanSpans, $exceededDepth);
        }

        $minLeadContext = max(512, min(8192, $maxSecretLen * 4));
        $maxWindowBytes = 131072;
        $scanPos = 0;

        while ($scanPos < $cleanLen) {
            $skip = strcspn($clean, '\\%', $scanPos);
            $escPos = $scanPos + $skip;
            if ($escPos >= $cleanLen) {
                break;
            }

            $winStart = max(0, $escPos - $minLeadContext);
            $backLimit = max(0, $escPos - 16384);
            while ($winStart > $backLimit) {
                $prevCh = $clean[$winStart - 1];
                if ($prevCh === ',' || $prevCh === '}' || $prevCh === ']' || $prevCh === ';') {
                    break;
                }
                if ($prevCh === ' ' || $prevCh === "\t" || $prevCh === '=' || $prevCh === '+' || $prevCh === ':') {
                    $sepBack = $winStart - 1;
                    while ($sepBack > $backLimit) {
                        $sc = $clean[$sepBack - 1];
                        if ($sc !== ' ' && $sc !== "\t" && $sc !== '=' && $sc !== '+' && $sc !== ':') {
                            break;
                        }
                        $sepBack--;
                    }
                    $wordBack = $sepBack;
                    while ($wordBack > $backLimit && self::isWordByte(ord($clean[$wordBack - 1]))) {
                        $wordBack--;
                    }
                    $winStart = $wordBack;
                    break;
                }
                $winStart--;
            }

            $winEnd = min($cleanLen, $escPos + 4096);
            $hardEnd = min($cleanLen, $winStart + $maxWindowBytes);
            while ($winEnd < $hardEnd) {
                while ($winEnd < $hardEnd) {
                    $c = $clean[$winEnd];
                    if ($c === ' ' || $c === "\t" || $c === ',' || $c === '}' || $c === ']' || $c === ';') {
                        break;
                    }
                    $winEnd++;
                }
                if ($winEnd >= $hardEnd) {
                    break;
                }
                $nextSkip = strcspn($clean, '\\%', $winEnd);
                if ($nextSkip <= 2048 && ($winEnd + $nextSkip) < $hardEnd) {
                    $winEnd = min($hardEnd, $winEnd + $nextSkip + 1024);
                    continue;
                }
                break;
            }

            $slice = substr($clean, $winStart, $winEnd - $winStart);
            if (!self::scanDecodesOnly($slice, null, null, $winStart, $sortedSecrets, $cleanSpans, $exceededDepth)) {
                return false;
            }
            if ($exceededDepth) {
                return true;
            }

            if ($winEnd >= $cleanLen) {
                break;
            }
            $nextPos = $winEnd - min(2048, $minLeadContext);
            $scanPos = $nextPos > $escPos ? $nextPos : ($escPos + 1);
        }

        return true;
    }

    /**
     * @return array{
     *     keywords: list<string>,
     *     lengths: list<int>,
     *     accept_bits: list<int>,
     *     char_masks: list<array<int, int>>,
     *     active_by_byte: array<int, list<int>>
     * }
     */
    private static function nfaTables(): array
    {
        if (self::$nfaTables !== null) {
            return self::$nfaTables;
        }

        $keywords = [
            // 0..9: Paymos prefixed tokens
            'pk_live_',
            'pk_test_',
            'rk_live_',
            'rk_test_',
            'sk_live_',
            'sk_test_',
            'rs_live_',
            'rs_test_',
            'whsec_',
            'wgt_',
            // 10..14: Auth schemes
            'hmac-sha256',
            'bearer',
            'basic',
            'token',
            'digest',
            // 15: Webhook v1 prefix
            'v1',
        ];

        $lengths = [];
        $acceptBits = [];
        $charMasks = [];
        $activeByByte = [];

        foreach ($keywords as $idx => $kw) {
            $kwLen = strlen($kw);
            $lengths[$idx] = $kwLen;
            $acceptBits[$idx] = 1 << ($kwLen - 1);
            $map = [];
            for ($b = 0; $b < $kwLen; $b++) {
                $ord = ord($kw[$b]);
                $map[$ord] = ($map[$ord] ?? 0) | (1 << $b);
            }
            $charMasks[$idx] = $map;
            foreach (array_keys($map) as $ord) {
                $activeByByte[$ord][] = $idx;
            }
        }

        self::$nfaTables = [
            'keywords'       => $keywords,
            'lengths'        => $lengths,
            'accept_bits'    => $acceptBits,
            'char_masks'     => $charMasks,
            'active_by_byte' => $activeByByte,
        ];

        return self::$nfaTables;
    }

    /**
     * @param array<int, int> $masks
     * @param array<int, array<int, int>> $starts
     * @param array{
     *     keywords: list<string>,
     *     lengths: list<int>,
     *     accept_bits: list<int>,
     *     char_masks: list<array<int, int>>,
     *     active_by_byte: array<int, list<int>>
     * } $tables
     * @return list<array{0: int, 1: int}>
     */
    private static function nfaFeedByte(
        int $byteOrd,
        int $rawPos,
        bool $allowSeed,
        bool $allowAuthSeed,
        bool $optional,
        array &$masks,
        array &$starts,
        array $tables
    ): array {
        $lower = ($byteOrd >= 0x41 && $byteOrd <= 0x5A) ? ($byteOrd + 32) : $byteOrd;
        $activeList = $tables['active_by_byte'][$lower] ?? null;

        if ($activeList === null) {
            if (!$optional) {
                for ($k = 0; $k < 16; $k++) {
                    $masks[$k] = 0;
                }
            }

            return [];
        }

        $charMasks = $tables['char_masks'];
        $lengths = $tables['lengths'];
        $acceptBits = $tables['accept_bits'];
        $accepted = [];

        if ($optional) {
            foreach ($activeList as $k) {
                $oldMask = $masks[$k];
                $seed = ($allowSeed || ($k >= 10 && $k <= 14 && $allowAuthSeed)) ? 1 : 0;
                if ($oldMask === 0 && $seed === 0) {
                    continue;
                }
                $advMask = (($oldMask << 1) | $seed) & $charMasks[$k][$lower];
                if ($advMask === 0) {
                    continue;
                }
                $kwLen = $lengths[$k];
                for ($b = $kwLen - 1; $b >= 0; $b--) {
                    $bit = 1 << $b;
                    if (($advMask & $bit) !== 0) {
                        $candStart = $b === 0 ? $rawPos : $starts[$k][$b - 1];
                        if (($oldMask & $bit) !== 0) {
                            if ($candStart < $starts[$k][$b]) {
                                $starts[$k][$b] = $candStart;
                            }
                        } else {
                            $starts[$k][$b] = $candStart;
                        }
                    }
                }
                $masks[$k] = $oldMask | $advMask;
                if (($advMask & $acceptBits[$k]) !== 0) {
                    $accepted[] = [$k, $starts[$k][$kwLen - 1]];
                }
            }

            return $accepted;
        }

        for ($k = 0; $k < 16; $k++) {
            $oldMask = $masks[$k];
            $cm = $charMasks[$k][$lower] ?? 0;
            if ($cm === 0) {
                $masks[$k] = 0;
                continue;
            }
            $seed = ($allowSeed || ($k >= 10 && $k <= 14 && $allowAuthSeed)) ? 1 : 0;
            if ($oldMask === 0 && $seed === 0) {
                continue;
            }
            $advMask = (($oldMask << 1) | $seed) & $cm;
            if ($advMask === 0) {
                $masks[$k] = 0;
                continue;
            }
            $kwLen = $lengths[$k];
            for ($b = $kwLen - 1; $b >= 0; $b--) {
                $bit = 1 << $b;
                if (($advMask & $bit) !== 0) {
                    $starts[$k][$b] = $b === 0 ? $rawPos : $starts[$k][$b - 1];
                }
            }
            $masks[$k] = $advMask;
            if (($advMask & $acceptBits[$k]) !== 0) {
                $accepted[] = [$k, $starts[$k][$kwLen - 1]];
            }
        }

        return $accepted;
    }

    /**
     * @param array<string, mixed> $st
     * @param list<array{0: int, 1: int}> $rawSpans
     */
    private static function nfaFlushSecret(array &$st, array &$rawSpans): void
    {
        if ($st['in_secret'] && $st['secret_has_tail'] && $st['secret_end'] > $st['secret_start']) {
            $isMaskedPk = $st['secret_is_pk']
                && preg_match(self::MASKED_PK_TAIL_RE, (string) $st['secret_tail_buf']) === 1;
            if (!$isMaskedPk) {
                $rawSpans[] = [(int) $st['secret_start'], (int) $st['secret_end']];
            }
        }
        $st['in_secret'] = false;
        $st['secret_start'] = -1;
        $st['secret_end'] = -1;
        $st['secret_has_tail'] = false;
        $st['secret_is_pk'] = false;
        $st['secret_tail_buf'] = '';
    }

    /**
     * @param array<string, mixed> $st
     * @param list<array{0: int, 1: int}> $rawSpans
     */
    private static function nfaFlushAuth(array &$st, string $stopChar, array &$rawSpans): void
    {
        if (
            ($st['auth_state'] === 3 || $st['auth_state'] === 4 || $st['auth_state'] === 5)
            && $st['auth_tok_start'] >= 0
            && $st['auth_tok_end'] > $st['auth_tok_start']
            && $st['auth_tok_buf'] !== self::REDACTED
        ) {
            $isNonParamAfterComma = !empty($st['auth_param_mode'])
                && !$st['auth_in_param_value']
                && ((int) $st['auth_tok_eq_count']) === 0;
            $isChallenge = $st['auth_in_challenge_header']
                && !$st['auth_has_non_ws_sep']
                && !$st['auth_tok_overflow']
                && $st['auth_quote'] === ''
                && !$st['auth_in_param_value']
                && ((int) $st['auth_tok_eq_count']) === 1
                && $stopChar === '"'
                && preg_match(self::CHALLENGE_PARAM_RE, (string) $st['auth_tok_buf']) === 1;
            if (!$isChallenge && !$isNonParamAfterComma) {
                $rawSpans[] = [(int) $st['auth_tok_start'], (int) $st['auth_tok_end']];
            }
        }
        self::nfaResetAuthToken($st);
    }

    /**
     * @param array<string, mixed> $st
     */
    private static function nfaResetAuthToken(array &$st): void
    {
        $st['auth_tok_start'] = -1;
        $st['auth_tok_end'] = -1;
        $st['auth_tok_buf'] = '';
        $st['auth_tok_overflow'] = false;
        $st['auth_tok_last_char'] = '';
        $st['auth_tok_prev_char'] = '';
        $st['auth_tok_eq_count'] = 0;
        $st['auth_in_param_value'] = false;
    }

    /**
     * @param array<string, mixed> $st
     * @param list<array{0: int, 1: int}> $rawSpans
     */
    private static function nfaFlushV1(array &$st, int $stopByteOrd, array &$rawSpans): void
    {
        if (
            $st['v1_state'] === 3
            && $st['v1_hex_count'] >= 16
            && $st['v1_hex_count'] <= 128
            && $st['v1_start'] >= 0
            && $st['v1_end'] > $st['v1_start']
        ) {
            $badFollow = $stopByteOrd === 0x5F
                || ($stopByteOrd >= 0x30 && $stopByteOrd <= 0x39)
                || ($stopByteOrd >= 0x41 && $stopByteOrd <= 0x46)
                || ($stopByteOrd >= 0x61 && $stopByteOrd <= 0x66);
            if (!$badFollow) {
                $rawSpans[] = [(int) $st['v1_start'], (int) $st['v1_end']];
            }
        }
        $st['v1_state'] = 0;
        $st['v1_key_quote'] = '';
        $st['v1_key_esc_quote'] = false;
        $st['v1_key_bs'] = 0;
        $st['v1_hex_count'] = 0;
        $st['v1_esc_hex_credit'] = 0;
        $st['v1_esc_hex_start'] = -1;
        $st['v1_start'] = -1;
        $st['v1_end'] = -1;
    }

    /**
     * @param array<string, mixed> $st
     * @param list<array{0: int, 1: int}> $accepted
     * @param list<array{0: int, 1: int}> $rawSpans
     */
    private static function nfaHandleAccepted(
        array &$st,
        array $accepted,
        int $nextPos,
        string $rawStr,
        int $hdrChallengeTokenStart,
        array &$rawSpans
    ): void {
        foreach ($accepted as [$kwIdx, $matchStart]) {
            if ($kwIdx <= 9) {
                if (!$st['in_secret']) {
                    $st['in_secret'] = true;
                    $st['secret_start'] = $matchStart;
                    $st['secret_end'] = $nextPos;
                    $st['secret_has_tail'] = false;
                    $st['secret_is_pk'] = ($kwIdx === 0 || $kwIdx === 1);
                    $st['secret_tail_buf'] = '';
                } else {
                    $st['secret_end'] = $nextPos;
                }
            } elseif ($kwIdx <= 14) {
                $st['prev_auth_accept'] = true;
                if (
                    ($st['auth_state'] === 3 || $st['auth_state'] === 4 || $st['auth_state'] === 5)
                    && $st['auth_tok_start'] >= 0
                    && $st['auth_tok_end'] > $st['auth_tok_start']
                ) {
                    self::nfaFlushAuth($st, '', $rawSpans);
                }
                if (
                    $st['auth_state'] === 0
                    || $st['auth_state'] === 3
                    || $st['auth_state'] === 4
                    || $st['auth_state'] === 5
                    || $st['auth_state'] === 7
                    || $st['auth_state'] === 8
                ) {
                    $st['auth_state'] = 1;
                    $st['auth_in_challenge_header'] = ($hdrChallengeTokenStart !== -1 && $matchStart === $hdrChallengeTokenStart);
                    $st['auth_has_non_ws_sep'] = false;
                    $st['auth_param_mode'] = false;
                    $st['auth_quote'] = '';
                    $st['auth_esc_quote'] = false;
                    $st['auth_esc_bs'] = 0;
                    $st['auth_esc_tok_start'] = -1;
                    $st['auth_scheme_quote'] = '';
                    $st['auth_scheme_esc_quote'] = false;
                    $st['auth_scheme_open_quote'] = '';
                    $st['auth_scheme_open_bs'] = 0;
                    self::nfaResetAuthToken($st);
                    if ($matchStart > 0 && ($rawStr[$matchStart - 1] === '"' || $rawStr[$matchStart - 1] === "'")) {
                        $bsCount = 0;
                        $bsPos = $matchStart - 2;
                        while ($bsPos >= 0 && $rawStr[$bsPos] === '\\') {
                            $bsCount++;
                            $bsPos--;
                        }
                        $oddBs = (($bsCount & 1) === 1) ? $bsCount : 0;
                        $st['auth_scheme_quote'] = $rawStr[$matchStart - 1];
                        $st['auth_scheme_esc_quote'] = $oddBs > 0;
                        $st['auth_scheme_open_quote'] = $rawStr[$matchStart - 1];
                        $st['auth_scheme_open_bs'] = $oddBs;
                    }
                }
            } elseif ($kwIdx === 15 && $st['v1_state'] === 0) {
                $st['v1_state'] = 1;
                $st['v1_hex_count'] = 0;
                $st['v1_esc_hex_credit'] = 0;
                $st['v1_esc_hex_start'] = -1;
                $st['v1_start'] = -1;
                $st['v1_end'] = -1;
                $st['v1_key_quote'] = '';
                $st['v1_key_esc_quote'] = false;
                $st['v1_key_bs'] = 0;
                if ($matchStart > 0 && ($rawStr[$matchStart - 1] === '"' || $rawStr[$matchStart - 1] === "'")) {
                    $v1Bs = 0;
                    $bsPos = $matchStart - 2;
                    while ($bsPos >= 0 && $rawStr[$bsPos] === '\\') {
                        $v1Bs++;
                        $bsPos--;
                    }
                    $oddV1Bs = (($v1Bs & 1) === 1) ? $v1Bs : 0;
                    $st['v1_key_quote'] = $rawStr[$matchStart - 1];
                    $st['v1_key_esc_quote'] = $oddV1Bs > 0;
                    $st['v1_key_bs'] = $oddV1Bs;
                }
            }
        }
    }

    /**
     * Track preceding HTTP header name in strict O(1) time/RAM per byte so `scanRawEscNfa`
     * allows `realm="..."` challenge preservation ONLY immediately after `WWW-Authenticate:` or
     * `Proxy-Authenticate:` (even when ANSI/SGR sequences appear between header name and scheme).
     */
    private static function nfaUpdateHeaderState(
        int &$hdrPhase,
        string &$hdrWord,
        bool &$hdrOverflow,
        bool &$hdrSawOpenQuote,
        int &$hdrChallengeTokenStart,
        int $pos,
        string $ch,
        int $chOrd,
        int $rawByte
    ): void {
        if ($rawByte < 0x20 && $rawByte !== 0x09) {
            $hdrPhase = 0;
            $hdrWord = '';
            $hdrOverflow = false;
            $hdrSawOpenQuote = false;
            $hdrChallengeTokenStart = -1;

            return;
        }

        if ($hdrPhase === 2) {
            if ($ch === ' ' || $ch === "\t") {
                return;
            }
            if (!$hdrSawOpenQuote && ($ch === '"' || $ch === "'")) {
                $hdrSawOpenQuote = true;

                return;
            }
            if (self::isWordByte($chOrd) || $ch === '-') {
                $hdrChallengeTokenStart = $pos;
                $hdrPhase = 0;
                $hdrWord = strtolower($ch);
                $hdrOverflow = false;
                $hdrSawOpenQuote = false;

                return;
            }
            $hdrPhase = 0;
            $hdrWord = '';
            $hdrOverflow = false;
            $hdrSawOpenQuote = false;
            $hdrChallengeTokenStart = -1;

            return;
        }

        if ($hdrPhase === 1) {
            if ($ch === ' ' || $ch === "\t" || $ch === '"' || $ch === "'" || $ch === '\\') {
                return;
            }
            if ($ch === ':') {
                if (!$hdrOverflow && ($hdrWord === 'www-authenticate' || $hdrWord === 'proxy-authenticate')) {
                    $hdrPhase = 2;
                    $hdrSawOpenQuote = false;
                    $hdrChallengeTokenStart = -1;
                } else {
                    $hdrPhase = 0;
                    $hdrChallengeTokenStart = -1;
                }
                $hdrWord = '';
                $hdrOverflow = false;

                return;
            }
            $hdrPhase = 0;
            $hdrChallengeTokenStart = -1;
            if (self::isWordByte($chOrd) || $ch === '-') {
                $hdrWord = strtolower($ch);
                $hdrOverflow = false;
            } else {
                $hdrWord = '';
                $hdrOverflow = false;
            }

            return;
        }

        if (self::isWordByte($chOrd) || $ch === '-') {
            if (strlen($hdrWord) < 24) {
                $hdrWord .= strtolower($ch);
            } else {
                $hdrOverflow = true;
            }

            return;
        }
        if ($ch === ':') {
            if (!$hdrOverflow && ($hdrWord === 'www-authenticate' || $hdrWord === 'proxy-authenticate')) {
                $hdrPhase = 2;
                $hdrSawOpenQuote = false;
                $hdrChallengeTokenStart = -1;
            } else {
                $hdrChallengeTokenStart = -1;
            }
            $hdrWord = '';
            $hdrOverflow = false;

            return;
        }
        if ($hdrWord !== '' && ($ch === ' ' || $ch === "\t" || $ch === '"' || $ch === "'")) {
            $hdrPhase = 1;

            return;
        }
        $hdrWord = '';
        $hdrOverflow = false;
        $hdrChallengeTokenStart = -1;
    }

    /**
     * Non-destructively advance active NFA tail state machines using a byte inside a stripped
     * non-SGR CSI, nF ESC, or 2-byte ESC sequence.
     *
     * Never flushes/resets active tail machines on non-matching ESC bytes and never transitions
     * `auth_state` from 2 (IN_SEP) to 3 (IN_TOKEN) on a stripped ESC byte.
     *
     * @param array<string, mixed> $st
     */
    private static function nfaAdvanceTailByteFromEsc(array &$st, int $pos, string $ch, int $chOrd): void
    {
        $nextPos = $pos + 1;

        if ($st['in_secret']) {
            $isTokenChar = $chOrd >= 0x21 && $chOrd <= 0x7E
                && $ch !== ',' && $ch !== '"' && $ch !== "'" && $ch !== '}' && $ch !== ']' && $ch !== ';' && $ch !== '\\' && $ch !== '<' && $ch !== '>';
            if ($isTokenChar) {
                $st['secret_has_tail'] = true;
                $st['secret_end'] = $nextPos;
                if (strlen((string) $st['secret_tail_buf']) < 24) {
                    $st['secret_tail_buf'] .= $ch;
                }
            }
        }

        if ($st['auth_state'] === 1) {
            if ($st['auth_scheme_quote'] !== '' && $ch === $st['auth_scheme_quote'] && !$st['auth_scheme_esc_quote']) {
                $st['auth_scheme_quote'] = '';
                $st['auth_scheme_open_quote'] = '';
                $st['auth_scheme_open_bs'] = 0;
            } elseif ($ch === ' ' || $ch === "\t") {
                $st['auth_state'] = 2;
                $st['auth_esc_tok_start'] = -1;
            } elseif ($ch === '=' || $ch === '+' || $ch === ':') {
                $st['auth_state'] = 2;
                $st['auth_has_non_ws_sep'] = true;
                $st['auth_esc_tok_start'] = -1;
            }
        } elseif ($st['auth_state'] === 2) {
            if ($ch === ' ' || $ch === "\t") {
                $st['auth_esc_tok_start'] = -1;
            } elseif ($ch === '=' || $ch === '+' || $ch === ':') {
                $st['auth_has_non_ws_sep'] = true;
                $st['auth_esc_tok_start'] = -1;
            } elseif ($ch === '"' || $ch === "'") {
                $st['auth_quote'] = $ch;
                $st['auth_esc_quote'] = false;
                $st['auth_esc_bs'] = 0;
                $st['auth_state'] = 3;
                self::nfaResetAuthToken($st);
            } elseif ($chOrd >= 0x21 && $chOrd <= 0x7E && !str_contains(',}];\\', $ch)) {
                if ($st['auth_esc_tok_start'] === -1) {
                    $st['auth_esc_tok_start'] = $pos;
                }
            }
        } elseif ($st['auth_state'] === 3) {
            if ($st['auth_quote'] !== '') {
                if (!$st['auth_esc_quote'] && $ch === $st['auth_quote'] && $st['auth_tok_start'] === -1) {
                    $st['auth_state'] = 2;
                    $st['auth_quote'] = '';
                    $st['auth_esc_quote'] = false;
                    $st['auth_esc_bs'] = 0;
                    $st['auth_esc_tok_start'] = -1;
                } elseif ($chOrd >= 0x21 && $chOrd <= 0x7E) {
                    if ($st['auth_tok_start'] === -1) {
                        $st['auth_tok_start'] = $pos;
                    }
                    $st['auth_tok_end'] = $nextPos;
                    if (strlen((string) $st['auth_tok_buf']) < 64) {
                        $st['auth_tok_buf'] .= $ch;
                    } else {
                        $st['auth_tok_overflow'] = true;
                    }
                }
            } elseif (!$st['auth_in_param_value']) {
                if ($ch === '=') {
                    $st['auth_tok_end'] = $nextPos;
                    $st['auth_tok_prev_char'] = $st['auth_tok_last_char'];
                    $st['auth_tok_last_char'] = '=';
                    $st['auth_tok_eq_count']++;
                    if (strlen((string) $st['auth_tok_buf']) < 64) {
                        $st['auth_tok_buf'] .= '=';
                    } else {
                        $st['auth_tok_overflow'] = true;
                    }
                } elseif ($ch === ' ' || $ch === "\t") {
                    if ($st['auth_tok_buf'] !== self::REDACTED) {
                        if ($st['auth_tok_last_char'] === '=') {
                            $st['auth_state'] = 5;
                        } else {
                            $st['auth_state'] = 4;
                        }
                    }
                } elseif (($ch === '"' || $ch === "'") && $st['auth_tok_last_char'] === '=') {
                    $isOuterClose = $st['auth_scheme_open_quote'] !== ''
                        && $st['auth_scheme_open_bs'] === 0
                        && $ch === $st['auth_scheme_open_quote'];
                    $isAllowedChallenge = $st['auth_in_challenge_header']
                        && !$st['auth_has_non_ws_sep']
                        && !$st['auth_tok_overflow']
                        && $ch === '"'
                        && preg_match(self::CHALLENGE_PARAM_RE, (string) $st['auth_tok_buf']) === 1;
                    if ($isAllowedChallenge) {
                        self::nfaResetAuthToken($st);
                        $st['auth_state'] = 6;
                        $st['auth_quote'] = '"';
                        $st['auth_param_mode'] = true;
                    } elseif (!$isOuterClose) {
                        $st['auth_quote'] = $ch;
                        $st['auth_esc_quote'] = false;
                        $st['auth_esc_bs'] = 0;
                        $st['auth_in_param_value'] = true;
                        $st['auth_tok_end'] = $nextPos;
                    }
                }
            }
        } elseif ($st['auth_state'] === 4) {
            if ($ch === '=') {
                $st['auth_tok_end'] = $nextPos;
                $st['auth_tok_prev_char'] = $st['auth_tok_last_char'];
                $st['auth_tok_last_char'] = '=';
                $st['auth_tok_eq_count']++;
                if (strlen((string) $st['auth_tok_buf']) < 64) {
                    $st['auth_tok_buf'] .= '=';
                } else {
                    $st['auth_tok_overflow'] = true;
                }
                $st['auth_state'] = 5;
            }
        } elseif ($st['auth_state'] === 5) {
            if ($ch === '"' || $ch === "'") {
                $isOuterClose = $st['auth_scheme_open_quote'] !== ''
                    && $st['auth_scheme_open_bs'] === 0
                    && $ch === $st['auth_scheme_open_quote'];
                $isAllowedChallenge = $st['auth_in_challenge_header']
                    && !$st['auth_has_non_ws_sep']
                    && !$st['auth_tok_overflow']
                    && $ch === '"'
                    && preg_match(self::CHALLENGE_PARAM_RE, (string) $st['auth_tok_buf']) === 1;
                if ($isAllowedChallenge) {
                    self::nfaResetAuthToken($st);
                    $st['auth_state'] = 6;
                    $st['auth_quote'] = '"';
                    $st['auth_param_mode'] = true;
                } elseif (!$isOuterClose) {
                    $st['auth_state'] = 3;
                    $st['auth_quote'] = $ch;
                    $st['auth_esc_quote'] = false;
                    $st['auth_esc_bs'] = 0;
                    $st['auth_in_param_value'] = true;
                    $st['auth_tok_end'] = $nextPos;
                }
            }
        }

        if ($st['v1_state'] === 1) {
            if ($st['v1_key_quote'] !== '') {
                if (!$st['v1_key_esc_quote'] && $ch === $st['v1_key_quote']) {
                    $st['v1_key_quote'] = '';
                }
            } elseif ($ch === '=' || $ch === ':') {
                $st['v1_state'] = 2;
                $st['v1_esc_hex_credit'] = 0;
                $st['v1_esc_hex_start'] = -1;
            }
        } elseif ($st['v1_state'] === 2) {
            if (ctype_xdigit($ch)) {
                if ($st['v1_esc_hex_start'] === -1) {
                    $st['v1_esc_hex_start'] = $pos;
                }
                $st['v1_esc_hex_credit']++;
            }
        } elseif ($st['v1_state'] === 3) {
            if (ctype_xdigit($ch)) {
                $st['v1_hex_count']++;
                $st['v1_end'] = $nextPos;
            }
        }
    }

    /**
     * Advance active NFA tail state machines (secret, auth token, v1 hex) by one normal byte at `$pos`.
     * Returns the advanced next position (`$pos + 1` or `$pos + escapeLen`).
     *
     * @param array<string, mixed> $st
     * @param list<array{0: int, 1: int}> $rawSpans
     */
    private static function nfaAdvanceTailByte(
        array &$st,
        string $raw,
        int $pos,
        int $len,
        string $ch,
        int $chOrd,
        array &$rawSpans
    ): int {
        $nextPos = $pos + 1;

        if ($st['in_secret']) {
            $isTokenChar = $chOrd >= 0x21 && $chOrd <= 0x7E
                && $ch !== ',' && $ch !== '"' && $ch !== "'" && $ch !== '}' && $ch !== ']' && $ch !== ';' && $ch !== '\\' && $ch !== '<' && $ch !== '>';
            if ($isTokenChar) {
                $st['secret_has_tail'] = true;
                $st['secret_end'] = $nextPos;
                if (strlen((string) $st['secret_tail_buf']) < 24) {
                    $st['secret_tail_buf'] .= $ch;
                }
            } else {
                self::nfaFlushSecret($st, $rawSpans);
            }
        }

        if ($st['auth_state'] === 1) {
            if ($st['auth_scheme_quote'] !== '' && !$st['auth_scheme_esc_quote'] && $ch === $st['auth_scheme_quote']) {
                $st['auth_scheme_quote'] = '';
                $st['auth_scheme_open_quote'] = '';
                $st['auth_scheme_open_bs'] = 0;
            } elseif ($st['auth_scheme_quote'] !== '' && $st['auth_scheme_esc_quote'] && $ch === '\\') {
                $closeMatch = self::matchQuoteOpener($raw, $pos, $len);
                if ($closeMatch['quote'] === $st['auth_scheme_quote'] && $closeMatch['bs'] === $st['auth_scheme_open_bs']) {
                    $st['auth_scheme_quote'] = '';
                    $st['auth_scheme_esc_quote'] = false;
                    $st['auth_scheme_open_quote'] = '';
                    $st['auth_scheme_open_bs'] = 0;
                    $nextPos = $pos + $closeMatch['len'];
                } else {
                    $st['auth_state'] = 0;
                }
            } elseif ($ch === ' ' || $ch === "\t") {
                $st['auth_state'] = 2;
                $st['auth_esc_tok_start'] = -1;
            } elseif ($ch === '=' || $ch === '+' || $ch === ':') {
                $st['auth_state'] = 2;
                $st['auth_has_non_ws_sep'] = true;
                $st['auth_esc_tok_start'] = -1;
            } else {
                $st['auth_state'] = 0;
            }
        } elseif ($st['auth_state'] === 2) {
            if ($ch === ' ' || $ch === "\t") {
                $st['auth_esc_tok_start'] = -1;
            } elseif ($ch === '=' || $ch === '+' || $ch === ':') {
                $st['auth_has_non_ws_sep'] = true;
                $st['auth_esc_tok_start'] = -1;
            } elseif ($ch === '\\' || $ch === '"' || $ch === "'") {
                $qMatch = self::matchQuoteOpener($raw, $pos, $len);
                if ($qMatch['quote'] !== '') {
                    $st['auth_quote'] = $qMatch['quote'];
                    $st['auth_esc_quote'] = $qMatch['bs'] > 0;
                    $st['auth_esc_bs'] = $qMatch['bs'];
                    $st['auth_state'] = 3;
                    self::nfaResetAuthToken($st);
                    $nextPos = $pos + $qMatch['len'];
                } else {
                    $st['auth_state'] = 0;
                }
            } elseif ($chOrd >= 0x21 && $chOrd <= 0x7E && $ch !== ',' && $ch !== '}' && $ch !== ']' && $ch !== ';') {
                $st['auth_state'] = 3;
                self::nfaResetAuthToken($st);
                $st['auth_tok_start'] = ($st['auth_esc_tok_start'] >= 0) ? (int) $st['auth_esc_tok_start'] : $pos;
                $st['auth_esc_tok_start'] = -1;
                $st['auth_tok_end'] = $nextPos;
                $st['auth_tok_buf'] = $ch;
                $st['auth_tok_last_char'] = $ch;
                $st['auth_tok_eq_count'] = ($ch === '=') ? 1 : 0;
            } else {
                $st['auth_state'] = 0;
            }
        } elseif ($st['auth_state'] === 3) {
            if ($st['auth_quote'] !== '') {
                if ($st['auth_tok_start'] === -1 && ($ch === ' ' || $ch === "\t")) {
                    // Leading spaces/tabs inside quotes (e.g. `Bearer "   REALTOKEN99"` or `Bearer "   " REALTOKEN99`)
                } elseif (($chOrd < 0x20 && $ch !== "\t") || $chOrd >= 0x7F) {
                    self::nfaFlushAuth($st, $ch, $rawSpans);
                    $st['auth_state'] = 0;
                } elseif ($st['auth_esc_quote'] && $ch === '\\') {
                    $bsEnd = $pos;
                    while ($bsEnd < $len && $raw[$bsEnd] === '\\') {
                        $bsEnd++;
                    }
                    $runBs = $bsEnd - $pos;
                    if ($runBs === $st['auth_esc_bs'] && $bsEnd < $len && $raw[$bsEnd] === $st['auth_quote']) {
                        $wasEmpty = $st['auth_tok_start'] === -1;
                        $nextPos = $bsEnd + 1;
                        if ($st['auth_in_param_value']) {
                            $st['auth_tok_end'] = $nextPos;
                            self::nfaFlushAuth($st, $ch, $rawSpans);
                            $st['auth_quote'] = '';
                            $st['auth_esc_quote'] = false;
                            $st['auth_esc_bs'] = 0;
                            $st['auth_param_mode'] = true;
                            $st['auth_saw_bws'] = false;
                            $st['auth_state'] = 7;
                        } else {
                            $wasRedacted = ($st['auth_tok_buf'] === self::REDACTED);
                            self::nfaFlushAuth($st, $ch, $rawSpans);
                            if ($wasEmpty) {
                                $st['auth_state'] = 1;
                                $st['auth_quote'] = '';
                                $st['auth_esc_quote'] = false;
                                $st['auth_esc_bs'] = 0;
                                $st['auth_has_non_ws_sep'] = false;
                            } elseif ($wasRedacted) {
                                $st['auth_quote'] = '';
                                $st['auth_esc_quote'] = false;
                                $st['auth_esc_bs'] = 0;
                                $st['auth_param_mode'] = true;
                                $st['auth_saw_bws'] = false;
                                $st['auth_state'] = 7;
                            } else {
                                $st['auth_state'] = 0;
                            }
                        }
                    } elseif (
                        $st['auth_scheme_open_quote'] !== ''
                        && $st['auth_scheme_open_bs'] > 0
                        && $runBs === $st['auth_scheme_open_bs']
                        && $bsEnd < $len
                        && $raw[$bsEnd] === $st['auth_scheme_open_quote']
                    ) {
                        self::nfaFlushAuth($st, $ch, $rawSpans);
                        $st['auth_state'] = 0;
                    } elseif (($runBs & 1) === 0) {
                        if ($st['auth_tok_start'] === -1) {
                            $st['auth_tok_start'] = $pos;
                        }
                        $nextPos = $bsEnd;
                        $st['auth_tok_end'] = $bsEnd;
                        $bufRem = 64 - strlen((string) $st['auth_tok_buf']);
                        if ($bufRem > 0) {
                            $st['auth_tok_buf'] .= substr($raw, $pos, min($runBs, $bufRem));
                        }
                        if ($runBs > $bufRem) {
                            $st['auth_tok_overflow'] = true;
                        }
                    } else {
                        $escAdv = self::quotedEscapeLen($raw, $bsEnd - 1, $len);
                        if ($escAdv > 0) {
                            if ($st['auth_tok_start'] === -1) {
                                $st['auth_tok_start'] = $pos;
                            }
                            $nextPos = ($bsEnd - 1) + $escAdv;
                            $st['auth_tok_end'] = $nextPos;
                            $segLen = $nextPos - $pos;
                            $bufRem = 64 - strlen((string) $st['auth_tok_buf']);
                            if ($bufRem > 0) {
                                $st['auth_tok_buf'] .= substr($raw, $pos, min($segLen, $bufRem));
                            }
                            if ($segLen > $bufRem) {
                                $st['auth_tok_overflow'] = true;
                            }
                        } else {
                            if ($runBs > 1) {
                                if ($st['auth_tok_start'] === -1) {
                                    $st['auth_tok_start'] = $pos;
                                }
                                $st['auth_tok_end'] = $bsEnd - 1;
                                $nextPos = $bsEnd;
                            }
                            self::nfaFlushAuth($st, $ch, $rawSpans);
                            $st['auth_state'] = 0;
                        }
                    }
                } elseif (!$st['auth_esc_quote'] && $ch === $st['auth_quote']) {
                    $wasEmpty = $st['auth_tok_start'] === -1;
                    if ($st['auth_in_param_value']) {
                        $st['auth_tok_end'] = $nextPos;
                        self::nfaFlushAuth($st, $ch, $rawSpans);
                        $st['auth_quote'] = '';
                        $st['auth_esc_quote'] = false;
                        $st['auth_esc_bs'] = 0;
                        $st['auth_param_mode'] = true;
                        $st['auth_saw_bws'] = false;
                        $st['auth_state'] = 7;
                    } else {
                        $wasRedacted = ($st['auth_tok_buf'] === self::REDACTED);
                        self::nfaFlushAuth($st, $ch, $rawSpans);
                        if ($wasEmpty) {
                            $st['auth_state'] = 1;
                            $st['auth_quote'] = '';
                            $st['auth_esc_quote'] = false;
                            $st['auth_esc_bs'] = 0;
                            $st['auth_has_non_ws_sep'] = false;
                        } elseif ($wasRedacted) {
                            $st['auth_quote'] = '';
                            $st['auth_esc_quote'] = false;
                            $st['auth_esc_bs'] = 0;
                            $st['auth_param_mode'] = true;
                            $st['auth_saw_bws'] = false;
                            $st['auth_state'] = 7;
                        } else {
                            $st['auth_state'] = 0;
                        }
                    }
                } elseif ($ch === '\\') {
                    $bsEnd = $pos;
                    while ($bsEnd < $len && $raw[$bsEnd] === '\\') {
                        $bsEnd++;
                    }
                    $runBs = $bsEnd - $pos;
                    if (($runBs & 1) === 0) {
                        if ($st['auth_tok_start'] === -1) {
                            $st['auth_tok_start'] = $pos;
                        }
                        $nextPos = $bsEnd;
                        $st['auth_tok_end'] = $bsEnd;
                        $bufRem = 64 - strlen((string) $st['auth_tok_buf']);
                        if ($bufRem > 0) {
                            $st['auth_tok_buf'] .= substr($raw, $pos, min($runBs, $bufRem));
                        }
                        if ($runBs > $bufRem) {
                            $st['auth_tok_overflow'] = true;
                        }
                    } else {
                        $escAdv = self::quotedEscapeLen($raw, $bsEnd - 1, $len);
                        if ($escAdv > 0) {
                            if ($st['auth_tok_start'] === -1) {
                                $st['auth_tok_start'] = $pos;
                            }
                            $nextPos = ($bsEnd - 1) + $escAdv;
                            $st['auth_tok_end'] = $nextPos;
                            $segLen = $nextPos - $pos;
                            $bufRem = 64 - strlen((string) $st['auth_tok_buf']);
                            if ($bufRem > 0) {
                                $st['auth_tok_buf'] .= substr($raw, $pos, min($segLen, $bufRem));
                            }
                            if ($segLen > $bufRem) {
                                $st['auth_tok_overflow'] = true;
                            }
                        } else {
                            if ($runBs > 1) {
                                if ($st['auth_tok_start'] === -1) {
                                    $st['auth_tok_start'] = $pos;
                                }
                                $st['auth_tok_end'] = $bsEnd - 1;
                                $nextPos = $bsEnd;
                            }
                            self::nfaFlushAuth($st, $ch, $rawSpans);
                            $st['auth_state'] = 0;
                        }
                    }
                } else {
                    if ($st['auth_tok_start'] === -1) {
                        $st['auth_tok_start'] = $pos;
                    }
                    $st['auth_tok_end'] = $nextPos;
                    if (strlen((string) $st['auth_tok_buf']) < 64) {
                        $st['auth_tok_buf'] .= $ch;
                    } else {
                        $st['auth_tok_overflow'] = true;
                    }
                }
            } else {
                // Unquoted auth token (or unquoted param value when auth_in_param_value is true)
                $isWs = ($ch === ' ' || $ch === "\t");
                $isHardDelim = $chOrd < 0x20 || $chOrd >= 0x7F || $ch === ',' || $ch === '}' || $ch === ']' || $ch === ';';
                if ($ch === ']' && $st['auth_tok_buf'] === '[REDACTED') {
                    $nextAfterBracket = $pos + 1;
                    $afterBracketIsDelim = $nextAfterBracket >= $len
                        || ord($raw[$nextAfterBracket]) <= 0x20
                        || ord($raw[$nextAfterBracket]) >= 0x7F
                        || str_contains(',}];"\'\\', $raw[$nextAfterBracket]);
                    if ($afterBracketIsDelim) {
                        $st['auth_tok_buf'] = self::REDACTED;
                    } else {
                        $isHardDelim = false;
                    }
                }

                if ($isWs) {
                    if (!$st['auth_in_param_value'] && $st['auth_tok_buf'] !== self::REDACTED) {
                        if ($st['auth_tok_last_char'] === '=') {
                            $st['auth_state'] = 5;
                        } else {
                            $st['auth_state'] = 4;
                        }
                    } else {
                        $wasParam = $st['auth_in_param_value'] || ((int) $st['auth_tok_eq_count']) > 0;
                        $wasRedacted = ($st['auth_tok_buf'] === self::REDACTED);
                        self::nfaFlushAuth($st, $ch, $rawSpans);
                        if ($wasParam || $wasRedacted) {
                            $st['auth_param_mode'] = true;
                            $st['auth_saw_bws'] = true;
                            $st['auth_state'] = 7;
                        } else {
                            $st['auth_state'] = 0;
                        }
                    }
                } elseif ($isHardDelim) {
                    $wasParam = $st['auth_in_param_value'] || ((int) $st['auth_tok_eq_count']) > 0;
                    $wasRedacted = ($st['auth_tok_buf'] === self::REDACTED);
                    self::nfaFlushAuth($st, $ch, $rawSpans);
                    if (($ch === ',' || $ch === ';') && $wasParam) {
                        $st['auth_param_mode'] = true;
                        $st['auth_saw_bws'] = false;
                        $st['auth_state'] = 8;
                    } elseif ($wasRedacted) {
                        $st['auth_param_mode'] = true;
                        $st['auth_saw_bws'] = false;
                        $st['auth_state'] = 7;
                    } else {
                        $st['auth_state'] = 0;
                    }
                } elseif (
                    !$st['auth_in_param_value']
                    && ($ch === '"' || $ch === "'" || $ch === '\\')
                    && $st['auth_tok_last_char'] === '='
                ) {
                    $qMatch = self::matchQuoteOpener($raw, $pos, $len);
                    if ($qMatch['quote'] === '') {
                        self::nfaFlushAuth($st, $ch, $rawSpans);
                        $st['auth_state'] = 0;
                    } else {
                        $valQuote = $qMatch['quote'];
                        $valBs = $qMatch['bs'];
                        $escValQuote = $valBs > 0;
                        $isOuterClose = $st['auth_scheme_open_quote'] !== ''
                            && $valQuote === $st['auth_scheme_open_quote']
                            && $valBs === $st['auth_scheme_open_bs'];
                        $isAllowedChallenge = $st['auth_in_challenge_header']
                            && !$st['auth_has_non_ws_sep']
                            && !$st['auth_tok_overflow']
                            && !$escValQuote
                            && $valQuote === '"'
                            && ((int) $st['auth_tok_eq_count']) === 1
                            && preg_match(self::CHALLENGE_PARAM_RE, (string) $st['auth_tok_buf']) === 1;

                        if ($isAllowedChallenge) {
                            self::nfaResetAuthToken($st);
                            $st['auth_state'] = 6;
                            $st['auth_quote'] = '"';
                            $st['auth_param_mode'] = true;
                        } elseif ($isOuterClose) {
                            self::nfaFlushAuth($st, $ch, $rawSpans);
                            $st['auth_state'] = 0;
                        } else {
                            $st['auth_quote'] = $valQuote;
                            $st['auth_esc_quote'] = $escValQuote;
                            $st['auth_esc_bs'] = $valBs;
                            $st['auth_in_param_value'] = true;
                            $nextPos = $pos + $qMatch['len'];
                            $st['auth_tok_end'] = $nextPos;
                        }
                    }
                } elseif ($ch === '"' || $ch === "'" || $ch === '\\') {
                    self::nfaFlushAuth($st, $ch, $rawSpans);
                    $st['auth_state'] = 0;
                } else {
                    $st['auth_tok_end'] = $nextPos;
                    $st['auth_tok_prev_char'] = $st['auth_tok_last_char'];
                    $st['auth_tok_last_char'] = $ch;
                    if ($ch === '=') {
                        $st['auth_tok_eq_count']++;
                    }
                    if (strlen((string) $st['auth_tok_buf']) < 64) {
                        $st['auth_tok_buf'] .= $ch;
                    } else {
                        $st['auth_tok_overflow'] = true;
                    }
                }
            }
        } elseif ($st['auth_state'] === 4) {
            // Peeking across optional BWS after an unquoted auth token for `name [BWS]=`
            if ($ch === ' ' || $ch === "\t") {
                // remain in state 4
            } elseif ($ch === '=') {
                $st['auth_tok_end'] = $nextPos;
                $st['auth_tok_prev_char'] = $st['auth_tok_last_char'];
                $st['auth_tok_last_char'] = '=';
                $st['auth_tok_eq_count']++;
                if (strlen((string) $st['auth_tok_buf']) < 64) {
                    $st['auth_tok_buf'] .= '=';
                } else {
                    $st['auth_tok_overflow'] = true;
                }
                $st['auth_state'] = 5;
            } elseif (($ch === ',' || $ch === ';') && ((int) $st['auth_tok_eq_count']) > 0) {
                self::nfaFlushAuth($st, $ch, $rawSpans);
                $st['auth_param_mode'] = true;
                $st['auth_saw_bws'] = false;
                $st['auth_state'] = 8;
            } elseif ($chOrd >= 0x21 && $chOrd <= 0x7E && !str_contains('}];"\'\\', $ch) && ((int) $st['auth_tok_eq_count']) > 0) {
                // BWS-separated auth-param (e.g. `realm=ok id=SECRET99`)
                self::nfaFlushAuth($st, ' ', $rawSpans);
                $st['auth_state'] = 3;
                $st['auth_quote'] = '';
                $st['auth_esc_quote'] = false;
                $st['auth_esc_bs'] = 0;
                $st['auth_param_mode'] = true;
                $st['auth_saw_bws'] = false;
                self::nfaResetAuthToken($st);
                $st['auth_tok_start'] = $pos;
                $st['auth_tok_end'] = $nextPos;
                $st['auth_tok_buf'] = $ch;
                $st['auth_tok_last_char'] = $ch;
                $st['auth_tok_eq_count'] = ($ch === '=') ? 1 : 0;
            } else {
                self::nfaFlushAuth($st, ' ', $rawSpans);
                $st['auth_state'] = 0;
            }
        } elseif ($st['auth_state'] === 5) {
            // Skipping optional BWS and repeated '=' after `name [BWS]=` before quoted or unquoted param value
            if ($ch === ' ' || $ch === "\t") {
                // remain in state 5
            } elseif ($ch === '=') {
                $st['auth_tok_end'] = $nextPos;
                $st['auth_tok_prev_char'] = $st['auth_tok_last_char'];
                $st['auth_tok_last_char'] = '=';
                $st['auth_tok_eq_count']++;
                if (strlen((string) $st['auth_tok_buf']) < 64) {
                    $st['auth_tok_buf'] .= '=';
                } else {
                    $st['auth_tok_overflow'] = true;
                }
                // remain in state 5 with auth_tok_eq_count > 1 (disallows challenge-param exemption)
            } elseif ($ch === '"' || $ch === "'" || $ch === '\\') {
                $qMatch = self::matchQuoteOpener($raw, $pos, $len);
                if ($qMatch['quote'] === '') {
                    self::nfaFlushAuth($st, $ch, $rawSpans);
                    $st['auth_state'] = 0;
                } else {
                    $valQuote = $qMatch['quote'];
                    $valBs = $qMatch['bs'];
                    $escValQuote = $valBs > 0;
                    $isOuterClose = $st['auth_scheme_open_quote'] !== ''
                        && $valQuote === $st['auth_scheme_open_quote']
                        && $valBs === $st['auth_scheme_open_bs'];
                    $isAllowedChallenge = $st['auth_in_challenge_header']
                        && !$st['auth_has_non_ws_sep']
                        && !$st['auth_tok_overflow']
                        && !$escValQuote
                        && $valQuote === '"'
                        && ((int) $st['auth_tok_eq_count']) === 1
                        && preg_match(self::CHALLENGE_PARAM_RE, (string) $st['auth_tok_buf']) === 1;

                    if ($isAllowedChallenge) {
                        self::nfaResetAuthToken($st);
                        $st['auth_state'] = 6;
                        $st['auth_quote'] = '"';
                        $st['auth_param_mode'] = true;
                    } elseif ($isOuterClose) {
                        self::nfaFlushAuth($st, $ch, $rawSpans);
                        $st['auth_state'] = 0;
                    } else {
                        $st['auth_state'] = 3;
                        $st['auth_quote'] = $valQuote;
                        $st['auth_esc_quote'] = $escValQuote;
                        $st['auth_esc_bs'] = $valBs;
                        $st['auth_in_param_value'] = true;
                        $nextPos = $pos + $qMatch['len'];
                        $st['auth_tok_end'] = $nextPos;
                    }
                }
            } elseif ($chOrd > 0x20 && $chOrd < 0x7F && !str_contains(',}];"\'\\', $ch)) {
                $st['auth_state'] = 3;
                $st['auth_quote'] = '';
                $st['auth_esc_quote'] = false;
                $st['auth_esc_bs'] = 0;
                $st['auth_in_param_value'] = true;
                $st['auth_tok_end'] = $nextPos;
            } else {
                self::nfaFlushAuth($st, $ch, $rawSpans);
                $st['auth_state'] = 0;
            }
        } elseif ($st['auth_state'] === 6) {
            // Skipping an allowed challenge parameter's quoted value (e.g. WWW-Authenticate: Basic realm="Paymos")
            if ($ch === '\\' && $pos + 1 < $len) {
                $nextPos = $pos + 2;
            } elseif ($ch === '"') {
                $st['auth_quote'] = '';
                $st['auth_saw_bws'] = false;
                $st['auth_state'] = 7;
            } elseif (($chOrd < 0x20 && $ch !== "\t") || $chOrd >= 0x7F) {
                $st['auth_quote'] = '';
                $st['auth_state'] = 0;
            }
        } elseif ($st['auth_state'] === 7) {
            // After an auth-param or [REDACTED] finished: continue across ',', ';', or BWS (with obs-fold check)
            if ($ch === ' ' || $ch === "\t") {
                $rawB = ord($raw[$pos]);
                if ($rawB === 0x0D || $rawB === 0x0A) {
                    $peek = $pos + 1;
                    while ($peek < $len && ($raw[$peek] === "\r" || $raw[$peek] === "\n")) {
                        $peek++;
                    }
                    if ($peek >= $len || ($raw[$peek] !== ' ' && $raw[$peek] !== "\t")) {
                        $st['auth_state'] = 0;
                        $st['auth_saw_bws'] = false;
                    } else {
                        $st['auth_saw_bws'] = true;
                    }
                } else {
                    $st['auth_saw_bws'] = true;
                }
            } elseif ($ch === ',' || $ch === ';') {
                $st['auth_saw_bws'] = false;
                $st['auth_state'] = 8;
            } elseif (!empty($st['auth_saw_bws']) && $chOrd >= 0x21 && $chOrd <= 0x7E && !str_contains('}];"\'\\', $ch)) {
                $st['auth_state'] = 3;
                $st['auth_quote'] = '';
                $st['auth_esc_quote'] = false;
                $st['auth_esc_bs'] = 0;
                $st['auth_param_mode'] = true;
                $st['auth_saw_bws'] = false;
                self::nfaResetAuthToken($st);
                $st['auth_tok_start'] = $pos;
                $st['auth_tok_end'] = $nextPos;
                $st['auth_tok_buf'] = $ch;
                $st['auth_tok_last_char'] = $ch;
                $st['auth_tok_eq_count'] = ($ch === '=') ? 1 : 0;
            } else {
                $st['auth_state'] = 0;
                $st['auth_saw_bws'] = false;
            }
        } elseif ($st['auth_state'] === 8) {
            // After ',' or ';' in an RFC 9110 auth-param list: skip OWS / obs-fold / empty elements before next param
            if ($ch === ' ' || $ch === "\t" || $ch === ',' || $ch === ';') {
                $rawB = ord($raw[$pos]);
                if ($rawB === 0x0D || $rawB === 0x0A) {
                    $peek = $pos + 1;
                    while ($peek < $len && ($raw[$peek] === "\r" || $raw[$peek] === "\n")) {
                        $peek++;
                    }
                    if ($peek >= $len || ($raw[$peek] !== ' ' && $raw[$peek] !== "\t")) {
                        $st['auth_state'] = 0;
                    }
                }
            } elseif ($chOrd >= 0x21 && $chOrd <= 0x7E && !str_contains('}];"\'\\', $ch)) {
                $st['auth_state'] = 3;
                $st['auth_quote'] = '';
                $st['auth_esc_quote'] = false;
                $st['auth_esc_bs'] = 0;
                $st['auth_param_mode'] = true;
                $st['auth_saw_bws'] = false;
                self::nfaResetAuthToken($st);
                $st['auth_tok_start'] = $pos;
                $st['auth_tok_end'] = $nextPos;
                $st['auth_tok_buf'] = $ch;
                $st['auth_tok_last_char'] = $ch;
                $st['auth_tok_eq_count'] = ($ch === '=') ? 1 : 0;
            } else {
                $st['auth_state'] = 0;
            }
        }

        if ($st['v1_state'] === 1) {
            if ($st['v1_key_quote'] !== '') {
                if (!$st['v1_key_esc_quote'] && $ch === $st['v1_key_quote']) {
                    $st['v1_key_quote'] = '';
                } elseif ($st['v1_key_esc_quote'] && $ch === '\\') {
                    $v1Close = self::matchQuoteOpener($raw, $pos, $len);
                    if ($v1Close['quote'] === $st['v1_key_quote'] && $v1Close['bs'] === $st['v1_key_bs']) {
                        $st['v1_key_quote'] = '';
                        $st['v1_key_esc_quote'] = false;
                        $st['v1_key_bs'] = 0;
                        $nextPos = $pos + $v1Close['len'];
                    } else {
                        $st['v1_state'] = 0;
                        $st['v1_key_quote'] = '';
                        $st['v1_key_esc_quote'] = false;
                        $st['v1_key_bs'] = 0;
                    }
                } else {
                    $st['v1_state'] = 0;
                    $st['v1_key_quote'] = '';
                    $st['v1_key_esc_quote'] = false;
                    $st['v1_key_bs'] = 0;
                }
            } elseif ($ch === ' ' || $ch === "\t") {
                // whitespace between key and separator
            } elseif ($ch === '=' || $ch === ':') {
                $st['v1_state'] = 2;
                $st['v1_esc_hex_credit'] = 0;
                $st['v1_esc_hex_start'] = -1;
            } else {
                // Reject unmatched closing quote after unquoted v1 (e.g. `v1":0123456789abcdef \x1b[0m`)
                $st['v1_state'] = 0;
            }
        } elseif ($st['v1_state'] === 2) {
            if ($ch === '=' || $ch === ':' || $ch === ' ' || $ch === "\t" || $ch === '"' || $ch === "'") {
                // Normal separator, whitespace, or quote resets ESC hex credit before hex begins
                $st['v1_esc_hex_credit'] = 0;
                $st['v1_esc_hex_start'] = -1;
            } elseif ($ch === '\\') {
                $p = $pos;
                while ($p < $len && $raw[$p] === '\\') {
                    $p++;
                }
                if ($p < $len && ($raw[$p] === '"' || $raw[$p] === "'")) {
                    $st['v1_esc_hex_credit'] = 0;
                    $st['v1_esc_hex_start'] = -1;
                    $nextPos = $p + 1;
                } else {
                    $st['v1_state'] = 0;
                    $st['v1_esc_hex_credit'] = 0;
                    $st['v1_esc_hex_start'] = -1;
                }
            } elseif (ctype_xdigit($ch)) {
                $st['v1_state'] = 3;
                $st['v1_hex_count'] = 1 + (int) $st['v1_esc_hex_credit'];
                $st['v1_start'] = ($st['v1_esc_hex_start'] >= 0) ? (int) $st['v1_esc_hex_start'] : $pos;
                $st['v1_esc_hex_credit'] = 0;
                $st['v1_esc_hex_start'] = -1;
                $st['v1_end'] = $nextPos;
            } else {
                $st['v1_state'] = 0;
                $st['v1_esc_hex_credit'] = 0;
                $st['v1_esc_hex_start'] = -1;
            }
        } elseif ($st['v1_state'] === 3) {
            if (ctype_xdigit($ch)) {
                $st['v1_hex_count']++;
                $st['v1_end'] = $nextPos;
            } else {
                self::nfaFlushV1($st, $chOrd, $rawSpans);
            }
        }

        return $nextPos;
    }

    /**
     * Merge saved NFA masks/starts into active masks/starts (earliest start wins).
     *
     * @param array<int, int> $masks
     * @param array<int, array<int, int>> $starts
     * @param array<int, int> $savedMasks
     * @param array<int, array<int, int>> $savedStarts
     * @param array{lengths: list<int>} $tables
     */
    private static function nfaMergeMasks(
        array &$masks,
        array &$starts,
        array $savedMasks,
        array $savedStarts,
        array $tables
    ): void {
        for ($k = 0; $k < 16; $k++) {
            $diff = $savedMasks[$k] & ~$masks[$k];
            $both = $savedMasks[$k] & $masks[$k];
            if ($diff !== 0 || $both !== 0) {
                $kwLen = $tables['lengths'][$k];
                for ($bitIdx = 0; $bitIdx < $kwLen; $bitIdx++) {
                    $bit = 1 << $bitIdx;
                    if (($diff & $bit) !== 0) {
                        $starts[$k][$bitIdx] = $savedStarts[$k][$bitIdx];
                    } elseif (($both & $bit) !== 0 && $savedStarts[$k][$bitIdx] < $starts[$k][$bitIdx]) {
                        $starts[$k][$bitIdx] = $savedStarts[$k][$bitIdx];
                    }
                }
                $masks[$k] |= $savedMasks[$k];
            }
        }
    }

    /**
     * Single-pass O(N) / O(1)-RAM optional-CSI Shift-Or bitmask NFA over raw input containing ESC/C1 bytes.
     *
     * @param list<array{0: int, 1: int}> $rawSpans
     */
    private static function scanRawEscNfa(string $raw, array &$rawSpans): void
    {
        $len = strlen($raw);
        if ($len === 0) {
            return;
        }

        $tables = self::nfaTables();
        /** @var array<int, int> $masks */
        $masks = array_fill(0, 16, 0);
        /** @var array<int, array<int, int>> $starts */
        $starts = [];
        for ($k = 0; $k < 16; $k++) {
            $starts[$k] = array_fill(0, $tables['lengths'][$k], 0);
        }

        $atBoundary = true;
        $pendingBareEsc = false;
        $refusedFailBel = -1;
        $refusedFailSt = -1;
        $hdrPhase = 0;
        $hdrWord = '';
        $hdrOverflow = false;
        $hdrSawOpenQuote = false;
        $hdrChallengeTokenStart = -1;

        $st = [
            'in_secret'                => false,
            'secret_start'             => -1,
            'secret_end'               => -1,
            'secret_has_tail'          => false,
            'secret_is_pk'             => false,
            'secret_tail_buf'          => '',
            'auth_state'               => 0,
            'auth_in_challenge_header' => false,
            'auth_param_mode'          => false,
            'auth_saw_bws'             => false,
            'auth_scheme_quote'        => '',
            'auth_scheme_esc_quote'    => false,
            'auth_scheme_open_quote'   => '',
            'auth_scheme_open_bs'      => 0,
            'auth_has_non_ws_sep'      => false,
            'auth_quote'               => '',
            'auth_esc_quote'           => false,
            'auth_esc_bs'              => 0,
            'auth_esc_tok_start'       => -1,
            'auth_tok_start'           => -1,
            'auth_tok_end'             => -1,
            'auth_tok_buf'             => '',
            'auth_tok_overflow'        => false,
            'auth_tok_last_char'       => '',
            'auth_tok_prev_char'       => '',
            'auth_tok_eq_count'        => 0,
            'auth_in_param_value'      => false,
            'v1_state'                 => 0,
            'v1_key_quote'             => '',
            'v1_key_esc_quote'         => false,
            'v1_key_bs'                => 0,
            'v1_hex_count'             => 0,
            'v1_esc_hex_credit'        => 0,
            'v1_esc_hex_start'         => -1,
            'v1_start'                 => -1,
            'v1_end'                   => -1,
            'prev_auth_accept'         => false,
        ];

        $i = 0;
        while ($i < $len) {
            $b = ord($raw[$i]);

            // 0) Bare-ESC + inner-CSI / bounded-explicit-terminator OSC/DCS/SOS/PM/APC re-fusion
            $csiIntroLen = 0;
            if ($pendingBareEsc) {
                if (self::isVt500IgnoredControl($b)) {
                    $i++;
                    continue;
                }
                if ($b === 0x5B) {
                    $pendingBareEsc = false;
                    $csiIntroLen = 1;
                } elseif ($b === 0x5D || $b === 0x50 || $b === 0x58 || $b === 0x5E || $b === 0x5F) {
                    $pendingBareEsc = false;
                    if ($b === 0x5D) {
                        $refusedEnd = self::scanRefusedStringEscapeEnd($raw, $i + 1, $len, true, $refusedFailBel);
                    } else {
                        $refusedEnd = self::scanRefusedStringEscapeEnd($raw, $i + 1, $len, false, $refusedFailSt);
                    }
                    if ($refusedEnd !== -1) {
                        $i = $refusedEnd;
                        continue;
                    }
                }
            }

            // 1) CSI introducer: ESC [ (with optional embedded VT500 C0/DEL), UTF-8 \xC2\x9B, raw 8-bit \x9B, or re-fused `[`
            if ($csiIntroLen === 0) {
                if ($b === 0x1B) {
                    $peekAfterEsc = $i + 1;
                    while ($peekAfterEsc < $len && self::isVt500IgnoredControl(ord($raw[$peekAfterEsc]))) {
                        $peekAfterEsc++;
                    }
                    if ($peekAfterEsc < $len && ord($raw[$peekAfterEsc]) === 0x5B) {
                        $csiIntroLen = $peekAfterEsc - $i + 1;
                    }
                } elseif ($b === 0xC2 && $i + 1 < $len && ord($raw[$i + 1]) === 0x9B) {
                    $csiIntroLen = 2;
                } elseif ($b === 0x9B) {
                    $csiIntroLen = 1;
                }
            }

            if ($csiIntroLen > 0) {
                $paramStart = $i + $csiIntroLen;
                $csi = self::scanCsiSequence($raw, $paramStart, $len);
                $paramEnd = $csi['param_end'];
                $interEnd = $csi['inter_end'];
                $finalPos = $csi['final_pos'];
                $finalByte = $csi['final_byte'];
                $j = $csi['next_pos'];

                // SGR (`m` with [0-9;:?]* params and no intermediates): skip transparently;
                // for parameterless `\x1b[m`, optionally feed `'m'` into keyword NFA (`h\x1b[mac-sha256 ...`)
                if (self::isSgrCsi($raw, $paramStart, $paramEnd, $interEnd, $finalPos, $finalByte)) {
                    if (!self::hasNonIgnoredBytes($raw, $paramStart, $paramEnd) && $finalPos !== -1) {
                        $accM = self::nfaFeedByte(
                            0x6D,
                            $finalPos,
                            false,
                            false,
                            true,
                            $masks,
                            $starts,
                            $tables,
                        );
                        if ($accM !== []) {
                            self::nfaHandleAccepted($st, $accM, $j, $raw, $hdrChallengeTokenStart, $rawSpans);
                        }
                    }
                    $i = $j;
                    continue;
                }

                $isStdStrip = self::isStandardStripCsi($raw, $paramStart, $paramEnd, $interEnd, $finalPos, $finalByte);

                // Non-SGR CSI: optionally feed parameter bytes, intermediate bytes, and final byte into NFA,
                // and advance tail state machines non-destructively for non-standard CSIs.
                $savedMasks = $masks;
                $savedStarts = $starts;
                $hasParamsOrInter = self::hasNonIgnoredBytes($raw, $paramStart, $interEnd);

                if ($hasParamsOrInter) {
                    for ($p = $paramStart; $p < $interEnd; $p++) {
                        $pByte = ord($raw[$p]);
                        if (self::isVt500IgnoredControl($pByte)) {
                            continue;
                        }
                        if (!$isStdStrip) {
                            self::nfaAdvanceTailByteFromEsc($st, $p, $raw[$p], $pByte);
                        }
                        $accP = self::nfaFeedByte(
                            $pByte,
                            $p,
                            true,
                            (bool) $st['prev_auth_accept'],
                            true,
                            $masks,
                            $starts,
                            $tables,
                        );
                        if ($accP !== []) {
                            self::nfaHandleAccepted($st, $accP, $p + 1, $raw, $hdrChallengeTokenStart, $rawSpans);
                        }
                    }

                    if ($finalPos !== -1) {
                        if (!$isStdStrip) {
                            self::nfaAdvanceTailByteFromEsc($st, $finalPos, chr($finalByte), $finalByte);
                        }
                        $accAfterParams = self::nfaFeedByte(
                            $finalByte,
                            $finalPos,
                            true,
                            (bool) $st['prev_auth_accept'],
                            true,
                            $masks,
                            $starts,
                            $tables,
                        );
                        $accFinalOnly = self::nfaFeedByte(
                            $finalByte,
                            $finalPos,
                            true,
                            (bool) $st['prev_auth_accept'],
                            true,
                            $savedMasks,
                            $savedStarts,
                            $tables,
                        );
                        self::nfaMergeMasks($masks, $starts, $savedMasks, $savedStarts, $tables);
                        $mergedAccepted = array_merge($accAfterParams, $accFinalOnly);
                        if ($mergedAccepted !== []) {
                            self::nfaHandleAccepted($st, $mergedAccepted, $j, $raw, $hdrChallengeTokenStart, $rawSpans);
                        }
                    }
                } elseif ($finalPos !== -1) {
                    if (!$isStdStrip) {
                        self::nfaAdvanceTailByteFromEsc($st, $finalPos, chr($finalByte), $finalByte);
                    }
                    $accepted = self::nfaFeedByte(
                        $finalByte,
                        $finalPos,
                        true,
                        (bool) $st['prev_auth_accept'],
                        true,
                        $masks,
                        $starts,
                        $tables,
                    );
                    if ($accepted !== []) {
                        self::nfaHandleAccepted($st, $accepted, $j, $raw, $hdrChallengeTokenStart, $rawSpans);
                    }
                }

                $atBoundary = true;
                $i = $j;
                continue;
            }

            // 2) Remaining 7-bit ESC sequences (OSC, DCS/SOS/PM/APC, nF, 2-byte ESC, lone ESC)
            if ($b === 0x1B) {
                $pAfterEsc = $i + 1;
                while ($pAfterEsc < $len && self::isVt500IgnoredControl(ord($raw[$pAfterEsc]))) {
                    $pAfterEsc++;
                }
                if ($pAfterEsc >= $len) {
                    $pendingBareEsc = true;
                    $i = $pAfterEsc;
                    continue;
                }
                $next = ord($raw[$pAfterEsc]);
                if ($next === 0x5D) {
                    $i = self::scanStringEscapeEnd($raw, $pAfterEsc + 1, $len, true);
                    continue;
                }
                if ($next === 0x50 || $next === 0x58 || $next === 0x5E || $next === 0x5F) {
                    $i = self::scanStringEscapeEnd($raw, $pAfterEsc + 1, $len, false);
                    continue;
                }
                if ($next >= 0x20 && $next <= 0x2F) {
                    // 7-bit nF ESC: optionally feed all intermediate bytes (0x20..0x2F) + optional final byte (0x30..0x7E)
                    $interStart = $pAfterEsc;
                    $j = $pAfterEsc + 1;
                    while ($j < $len) {
                        $nb = ord($raw[$j]);
                        if (($nb >= 0x20 && $nb <= 0x2F) || self::isVt500IgnoredControl($nb)) {
                            $j++;
                        } else {
                            break;
                        }
                    }
                    $interEnd = $j;
                    $finalPos = -1;
                    $finalByte = 0;
                    if ($j < $len && ord($raw[$j]) >= 0x30 && ord($raw[$j]) <= 0x7E) {
                        $finalPos = $j;
                        $finalByte = ord($raw[$j]);
                        $j++;
                    }

                    $savedMasks = $masks;
                    $savedStarts = $starts;
                    for ($p = $interStart; $p < $interEnd; $p++) {
                        $pByte = ord($raw[$p]);
                        if (self::isVt500IgnoredControl($pByte)) {
                            continue;
                        }
                        self::nfaAdvanceTailByteFromEsc($st, $p, $raw[$p], $pByte);
                        $accInter = self::nfaFeedByte(
                            $pByte,
                            $p,
                            true,
                            (bool) $st['prev_auth_accept'],
                            true,
                            $masks,
                            $starts,
                            $tables,
                        );
                        if ($accInter !== []) {
                            self::nfaHandleAccepted($st, $accInter, $p + 1, $raw, $hdrChallengeTokenStart, $rawSpans);
                        }
                    }
                    if ($finalPos !== -1) {
                        self::nfaAdvanceTailByteFromEsc($st, $finalPos, chr($finalByte), $finalByte);
                        $accAfterInter = self::nfaFeedByte(
                            $finalByte,
                            $finalPos,
                            true,
                            (bool) $st['prev_auth_accept'],
                            true,
                            $masks,
                            $starts,
                            $tables,
                        );
                        $accFinalOnly = self::nfaFeedByte(
                            $finalByte,
                            $finalPos,
                            true,
                            (bool) $st['prev_auth_accept'],
                            true,
                            $savedMasks,
                            $savedStarts,
                            $tables,
                        );
                        self::nfaMergeMasks($masks, $starts, $savedMasks, $savedStarts, $tables);
                        $mergedNf = array_merge($accAfterInter, $accFinalOnly);
                        if ($mergedNf !== []) {
                            self::nfaHandleAccepted($st, $mergedNf, $j, $raw, $hdrChallengeTokenStart, $rawSpans);
                        }
                    }

                    $atBoundary = true;
                    $i = $j;
                    continue;
                }
                if ($next >= 0x30 && $next <= 0x7E) {
                    // 2-byte ESC: advance tail state machines non-destructively AND optionally feed keyword NFA
                    self::nfaAdvanceTailByteFromEsc($st, $pAfterEsc, $raw[$pAfterEsc], $next);
                    $acc2 = self::nfaFeedByte($next, $pAfterEsc, true, (bool) $st['prev_auth_accept'], true, $masks, $starts, $tables);
                    $j = $pAfterEsc + 1;
                    if ($acc2 !== []) {
                        self::nfaHandleAccepted($st, $acc2, $j, $raw, $hdrChallengeTokenStart, $rawSpans);
                    }
                    $atBoundary = true;
                    $i = $j;
                    continue;
                }
                // Lone ESC (e.g. `\x1b\x1b[0m[...`): record pending bare ESC for re-fusion detection
                $pendingBareEsc = true;
                $i = $pAfterEsc;
                continue;
            }

            // 3) UTF-8 C1 (non-CSI, since \xC2\x9B was handled above)
            if ($b === 0xC2 && $i + 1 < $len) {
                $next = ord($raw[$i + 1]);
                if ($next >= 0x80 && $next <= 0x9F) {
                    if ($next === 0x9D) {
                        $i = self::scanStringEscapeEnd($raw, $i + 2, $len, true);
                        continue;
                    }
                    if ($next === 0x90 || $next === 0x98 || $next === 0x9E || $next === 0x9F) {
                        $i = self::scanStringEscapeEnd($raw, $i + 2, $len, false);
                        continue;
                    }
                    $pendingBareEsc = false;
                    $hdrPhase = 0;
                    $hdrWord = '';
                    $hdrOverflow = false;
                    $hdrSawOpenQuote = false;
                    $hdrChallengeTokenStart = -1;
                    self::nfaFlushSecret($st, $rawSpans);
                    if ($st['auth_state'] === 3 || $st['auth_state'] === 4 || $st['auth_state'] === 5) {
                        self::nfaFlushAuth($st, ' ', $rawSpans);
                        $st['auth_state'] = 0;
                    } elseif ($st['auth_state'] === 1) {
                        $st['auth_state'] = 2;
                    }
                    self::nfaFlushV1($st, 0x20, $rawSpans);
                    $masks = array_fill(0, 16, 0);
                    $atBoundary = true;
                    $st['prev_auth_accept'] = false;
                    $i += 2;
                    continue;
                }
            }

            // 4) Invalid raw 8-bit C1 bytes (non-0x9B)
            if ($b >= 0x80 && $b <= 0x9F) {
                if ($b === 0x9D) {
                    $i = self::scanStringEscapeEnd($raw, $i + 1, $len, true);
                } elseif ($b === 0x90 || $b === 0x98 || $b === 0x9E || $b === 0x9F) {
                    $i = self::scanStringEscapeEnd($raw, $i + 1, $len, false);
                } else {
                    $i++;
                }
                continue;
            }

            // 5) Valid UTF-8 multibyte (non-C1) or U+2028/U+2029
            if ($b >= 0xC2) {
                $utf8Len = self::validUtf8MultibyteLen($raw, $i, $len);
                $stepLen = $utf8Len > 0 ? $utf8Len : 1;
                $pendingBareEsc = false;
                $hdrPhase = 0;
                $hdrWord = '';
                $hdrOverflow = false;
                $hdrSawOpenQuote = false;
                $hdrChallengeTokenStart = -1;
                self::nfaFlushSecret($st, $rawSpans);
                if ($st['auth_state'] === 3 || $st['auth_state'] === 4 || $st['auth_state'] === 5) {
                    self::nfaFlushAuth($st, '', $rawSpans);
                    $st['auth_state'] = 0;
                } elseif ($st['auth_state'] === 1 || $st['auth_state'] === 2) {
                    $st['auth_state'] = 0;
                }
                self::nfaFlushV1($st, $b, $rawSpans);
                $masks = array_fill(0, 16, 0);
                $atBoundary = true;
                $st['prev_auth_accept'] = false;
                $i += $stepLen;
                continue;
            }

            // 6) Normal ASCII byte (0x00..0x7F excluding 0x1B)
            $pendingBareEsc = false;
            $ch = ($b < 0x20 || $b === 0x7F) ? ' ' : $raw[$i];
            $chOrd = ord($ch);

            self::nfaUpdateHeaderState(
                $hdrPhase,
                $hdrWord,
                $hdrOverflow,
                $hdrSawOpenQuote,
                $hdrChallengeTokenStart,
                $i,
                $ch,
                $chOrd,
                $b,
            );

            $nextPos = self::nfaAdvanceTailByte($st, $raw, $i, $len, $ch, $chOrd, $rawSpans);

            $seedBoundary = $atBoundary || self::isSecretStartBoundary($raw, $i);
            $accNorm = self::nfaFeedByte($chOrd, $i, $seedBoundary, (bool) $st['prev_auth_accept'], false, $masks, $starts, $tables);
            $st['prev_auth_accept'] = false;
            if ($accNorm !== []) {
                self::nfaHandleAccepted($st, $accNorm, $nextPos, $raw, $hdrChallengeTokenStart, $rawSpans);
            }

            $atBoundary = !self::isWordByte($chOrd);
            $i = $nextPos;
        }

        self::nfaFlushSecret($st, $rawSpans);
        if ($st['auth_state'] === 3 || $st['auth_state'] === 4 || $st['auth_state'] === 5) {
            self::nfaFlushAuth($st, '', $rawSpans);
        }
        self::nfaFlushV1($st, 0, $rawSpans);
    }

    /**
     * @param list<array{0: int, 1: int}> $spans
     */
    private static function applySpans(string $clean, array $spans): string
    {
        usort(
            $spans,
            static function (array $a, array $b): int {
                if ($a[0] !== $b[0]) {
                    return $a[0] <=> $b[0];
                }

                return $b[1] <=> $a[1];
            },
        );

        $merged = [$spans[0]];
        $spanCount = count($spans);
        for ($i = 1; $i < $spanCount; $i++) {
            $lastIdx = count($merged) - 1;
            $start = $spans[$i][0];
            $end = $spans[$i][1];
            if ($start <= $merged[$lastIdx][1]) {
                if ($end > $merged[$lastIdx][1]) {
                    $merged[$lastIdx][1] = $end;
                }
            } else {
                $merged[] = [$start, $end];
            }
        }

        $cleanLen = strlen($clean);
        $out = '';
        $cursor = 0;
        foreach ($merged as [$start, $end]) {
            if ($start > $cursor) {
                $out .= substr($clean, $cursor, $start - $cursor);
            }
            $out .= self::REDACTED;
            $cursor = $end;
        }
        if ($cursor < $cleanLen) {
            $out .= substr($clean, $cursor);
        }

        return $out;
    }
}
