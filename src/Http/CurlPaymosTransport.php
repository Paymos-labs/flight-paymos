<?php

declare(strict_types=1);

namespace Paymos\Flight\Http;

use InvalidArgumentException;
use Paymos\Flight\PaymosApiException;
use Paymos\Flight\PaymosCatalog;
use Paymos\Flight\PaymosProblemDetails;
use Paymos\Flight\PaymosRedactor;
use Paymos\Flight\PaymosSigner;
use Paymos\Flight\PaymosWebhookVerifier;

/**
 * Hardened PHP 8.2+ ext-curl transport for Paymos Merchant API v1.
 *
 * Security invariants:
 * - Strict URL validation: rejects controls, whitespace, backslashes, userinfo (@), fragments (#),
 *   untrusted origins, unsafe paths, and malformed query strings before opening any socket
 * - Strict RFC 9110 header name & control-free header value validation
 * - Strict TLS 1.2+, certificate verification (VERIFYPEER=true), hostname match (VERIFYHOST=2)
 * - Redirects completely disabled (FOLLOWLOCATION=false, MAXREDIRS=0, REDIR_PROTOCOLS pinned)
 * - Environment proxy hijacking disabled (PROXY='', NOPROXY='*')
 * - Protocol pinning: HTTPS-only by default (HTTP permitted only on explicit loopback opt-in)
 * - No transparent gzip/deflate decompression (Accept-Encoding: identity; prevents zip bombs)
 * - Streaming CURLOPT_WRITEFUNCTION aborts transfer immediately once response exceeds $maxResponseBytes (>= 1)
 * - Bounded CURLOPT_HEADERFUNCTION (<= 64 KiB total, <= 200 header lines)
 */
final class CurlPaymosTransport implements PaymosTransportInterface
{
    private const MAX_HEADER_BYTES = 65536;
    private const MAX_HEADER_LINES = 200;
    private const HEADER_VALUE_FORBIDDEN_RE = '/[\x00-\x08\x0A-\x1F\x7F]/';

    /**
     * @param array<string, string> $headers
     * @throws PaymosApiException
     */
    public function send(
        string $method,
        string $url,
        array $headers,
        ?string $body,
        int $timeoutSeconds,
        bool $allowLoopbackHttp,
        int $maxResponseBytes = PaymosCatalog::MAX_RESPONSE_BYTES
    ): HttpResponse {
        if (!extension_loaded('curl')) {
            throw new PaymosApiException(
                PaymosProblemDetails::create(
                    502,
                    'curl_unavailable',
                    'PHP ext-curl is required for the default Paymos HTTP transport.',
                    'Bad Gateway'
                )
            );
        }

        if ($maxResponseBytes < 1 || $maxResponseBytes > PaymosCatalog::MAX_RESPONSE_BYTES) {
            throw new PaymosApiException(
                PaymosProblemDetails::create(
                    400,
                    'invalid_max_response_bytes',
                    'maxResponseBytes must be between 1 and 1048576 bytes.',
                    'Bad Request'
                )
            );
        }

        // Strict URL validation before opening any socket
        if (
            $url === ''
            || strlen($url) > PaymosCatalog::MAX_URL_LENGTH
            || preg_match('/\A[\x21-\x7E]+\z/', $url) !== 1
            || PaymosRedactor::containsControlChar($url)
            || strpbrk($url, "\\@#") !== false
        ) {
            throw new PaymosApiException(
                PaymosProblemDetails::create(400, 'invalid_url', 'Invalid Paymos API request URL.', 'Bad Request')
            );
        }

        $parsed = parse_url($url);
        if (
            !is_array($parsed)
            || !isset($parsed['scheme'], $parsed['host'])
            || isset($parsed['user'])
            || isset($parsed['pass'])
            || isset($parsed['fragment'])
        ) {
            throw new PaymosApiException(
                PaymosProblemDetails::create(400, 'invalid_url', 'Invalid Paymos API request URL.', 'Bad Request')
            );
        }

        $origin = $parsed['scheme'] . '://' . $parsed['host'] . (isset($parsed['port']) ? ':' . $parsed['port'] : '');
        $path = isset($parsed['path']) && $parsed['path'] !== '' ? $parsed['path'] : '/';
        try {
            PaymosSigner::validateApiBaseUrl($origin, $allowLoopbackHttp);
            PaymosSigner::validateApiPath($path);
            if (isset($parsed['query']) && $parsed['query'] !== '') {
                PaymosSigner::canonicalizeQuery($parsed['query']);
            }
        } catch (InvalidArgumentException) {
            throw new PaymosApiException(
                PaymosProblemDetails::create(400, 'untrusted_origin', 'Untrusted or malformed Paymos API request URL rejected.', 'Bad Request')
            );
        }

        // Strict RFC 9110 header name & control-free value validation
        $headerList = [];
        foreach ($headers as $name => $value) {
            if (
                !PaymosWebhookVerifier::isValidRfc9110HeaderName($name)
                || !is_string($value)
                || preg_match('//u', $value) !== 1
                || preg_match(self::HEADER_VALUE_FORBIDDEN_RE, $value) === 1
                || preg_match('/[\x{0080}-\x{009F}\x{2028}\x{2029}]/u', $value) === 1
            ) {
                throw new PaymosApiException(
                    PaymosProblemDetails::create(400, 'invalid_header', 'Invalid outbound HTTP request header.', 'Bad Request')
                );
            }
            $headerList[] = $name . ': ' . $value;
        }
        // Prevent cURL from emitting an automatic "Expect: 100-continue" on larger JSON bodies
        $headerList[] = 'Expect:';

        $ch = curl_init();
        if ($ch === false) {
            throw new PaymosApiException(
                PaymosProblemDetails::create(502, 'transport_error', 'Unable to initialize cURL transport.', 'Bad Gateway')
            );
        }

        $responseHeaders = [];
        $headerBytes = 0;
        $headerLines = 0;
        $headerOverflow = false;

        $responseBody = '';
        $bodyBytes = 0;
        $bodyOverflow = false;

        $options = [
            CURLOPT_URL            => $url,
            CURLOPT_CUSTOMREQUEST  => strtoupper($method),
            CURLOPT_HTTPHEADER     => $headerList,
            CURLOPT_RETURNTRANSFER => false,
            CURLOPT_HEADER         => false,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_MAXREDIRS      => 0,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_SSLVERSION     => CURL_SSLVERSION_TLSv1_2,
            CURLOPT_PROXY          => '',
            CURLOPT_NOPROXY        => '*',
            CURLOPT_CONNECTTIMEOUT => min(10, max(1, $timeoutSeconds)),
            CURLOPT_TIMEOUT        => max(1, $timeoutSeconds),
            CURLOPT_NOSIGNAL       => true,
            CURLOPT_HEADERFUNCTION => static function ($curl, string $line) use (
                &$responseHeaders,
                &$headerBytes,
                &$headerLines,
                &$headerOverflow
            ): int {
                $len = strlen($line);
                $headerBytes += $len;
                $headerLines++;
                if ($headerBytes > self::MAX_HEADER_BYTES || $headerLines > self::MAX_HEADER_LINES) {
                    $headerOverflow = true;

                    return 0;
                }

                $trimmed = trim($line);
                if ($trimmed === '') {
                    return $len;
                }
                if (str_starts_with(strtoupper($trimmed), 'HTTP/')) {
                    $responseHeaders = [];

                    return $len;
                }
                $colon = strpos($trimmed, ':');
                if ($colon !== false) {
                    $hName = strtolower(trim(substr($trimmed, 0, $colon)));
                    $hVal = trim(substr($trimmed, $colon + 1));
                    if ($hName !== '') {
                        $responseHeaders[$hName][] = $hVal;
                    }
                }

                return $len;
            },
            CURLOPT_WRITEFUNCTION => static function ($curl, string $chunk) use (
                &$responseBody,
                &$bodyBytes,
                &$bodyOverflow,
                $maxResponseBytes
            ): int {
                $chunkLen = strlen($chunk);
                if ($bodyBytes + $chunkLen > $maxResponseBytes) {
                    $bodyOverflow = true;

                    return 0;
                }
                $responseBody .= $chunk;
                $bodyBytes += $chunkLen;

                return $chunkLen;
            },
        ];

        $isLoopbackHttpUrl = ($allowLoopbackHttp && strtolower((string) $parsed['scheme']) === 'http');
        if (defined('CURLOPT_PROTOCOLS_STR')) {
            $options[CURLOPT_PROTOCOLS_STR] = $isLoopbackHttpUrl ? 'http,https' : 'https';
        } else {
            $options[CURLOPT_PROTOCOLS] = $isLoopbackHttpUrl
                ? (CURLPROTO_HTTP | CURLPROTO_HTTPS)
                : CURLPROTO_HTTPS;
        }
        if (defined('CURLOPT_REDIR_PROTOCOLS_STR')) {
            $options[CURLOPT_REDIR_PROTOCOLS_STR] = 'https';
        } elseif (defined('CURLOPT_REDIR_PROTOCOLS')) {
            $options[CURLOPT_REDIR_PROTOCOLS] = CURLPROTO_HTTPS;
        }

        if ($body !== null && $body !== '') {
            $options[CURLOPT_POSTFIELDS] = $body;
        } elseif (strtoupper($method) === 'POST') {
            $headerList[] = 'Content-Length: 0';
            $options[CURLOPT_HTTPHEADER] = $headerList;
        }

        if (!curl_setopt_array($ch, $options)) {
            curl_close($ch);

            throw new PaymosApiException(
                PaymosProblemDetails::create(
                    502,
                    'transport_configuration_error',
                    'Unable to configure hardened cURL transport options.',
                    'Bad Gateway'
                )
            );
        }

        try {
            $ok = curl_exec($ch);
            $errno = curl_errno($ch);
            $statusCode = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        } finally {
            curl_close($ch);
        }

        if ($bodyOverflow) {
            throw new PaymosApiException(
                PaymosProblemDetails::create(
                    502,
                    'response_too_large',
                    'Paymos API response exceeded the 1 MiB safety limit.',
                    'Bad Gateway'
                )
            );
        }

        if ($headerOverflow) {
            throw new PaymosApiException(
                PaymosProblemDetails::create(
                    502,
                    'response_headers_too_large',
                    'Paymos API response headers exceeded safety limits.',
                    'Bad Gateway'
                )
            );
        }

        if ($ok === false || $errno !== 0) {
            if ($errno === CURLE_OPERATION_TIMEDOUT) {
                throw new PaymosApiException(
                    PaymosProblemDetails::create(
                        504,
                        'request_timeout',
                        'Paymos API request timed out.',
                        'Gateway Timeout'
                    )
                );
            }

            throw new PaymosApiException(
                PaymosProblemDetails::create(
                    502,
                    'transport_error',
                    'Paymos API transport error.',
                    'Bad Gateway'
                )
            );
        }

        return new HttpResponse($statusCode, $responseHeaders, $responseBody);
    }
}
