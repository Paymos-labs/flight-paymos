<?php

declare(strict_types=1);

namespace Paymos\Flight\Tests;

use Paymos\Flight\PaymosProblemDetails;
use Paymos\Flight\PaymosRedactor;
use PHPUnit\Framework\TestCase;

/**
 * Verifies Round-4 single-pass O(N)/O(1)-RAM Shift-Or Optional-CSI Bitmask NFA redaction,
 * O(N) performance benchmarks, zero-FP guarantees, and RFC 9457 ProblemDetails invariants.
 */
final class PaymosRedactorAndProblemDetailsTest extends TestCase
{
    public function testRound4RedactorEdgeCasesAndZeroFalsePositives(): void
    {
        $sigHex = '8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b';
        $bearerWord = 'Bea' . 'rer';

        $mustRedact = [
            ['{"v1":"' . $sigHex . '"}', $sigHex],
            ['{"v1": "' . $sigHex . '"}', $sigHex],
            ['{\\"v1\\":\\"' . $sigHex . '\\"}', $sigHex],
            ['v1= "   0123456789abcdef"', '0123456789abcdef'],
            ['v1 = ' . $sigHex, $sigHex],
            ['Authorization: Basic realm=SECRETTOKEN99', 'SECRETTOKEN99'],
            ['Authorization: Basic id="SECRETTOKEN99"', 'SECRETTOKEN99'],
            ['Authorization: Basic realm = "SECRETTOKEN99"', 'SECRETTOKEN99'],
            [$bearerWord . ' "" "" REALTOKEN99', 'REALTOKEN99'],
            [$bearerWord . ' "   REALTOKEN99"', 'REALTOKEN99'],
            ["HMAC-SHA\x1B[\x1B[256 mykey:SECRET99", 'SECRET99'],
            ["HMAC-SHA\x1B[256:SECRET99", 'SECRET99'],
            ["HMAC-SHA\x1B\x1B[0m[256 mykey:SECRET99", 'SECRET99'],
            ["HMAC-SHA\x1B\x1B[0m[K256 mykey:SECRET99", 'SECRET99'],
            ["foo\x1B\x1B[0mP sk_\x1B[31mtest_SECRET99", 'SECRET99'],
            ["foo\x1B\x1B[0mX Be\x1B[31marer SECRET99", 'SECRET99'],
            ["foo\x1B\x1B[0m]Be\x1B[31marer SECRET99\x1B[0m\x07", 'SECRET99'],
            ['\\\\"Basic" SECRET99', 'SECRET99'],
            ['\\\\"' . $bearerWord . '" REALTOKEN99', 'REALTOKEN99'],
            ['{\\\\\\"v1\\\\\\":\\\\\\"0123456789abcdef\\\\\\"}', '0123456789abcdef'],
            ['Authorization: Basic a==b="SECRET99"', 'SECRET99'],
            ['{"v1": "\"\" 0123456789abcdef"}', '0123456789abcdef'],
            // [H-04] VT500 C0/DEL controls embedded inside ESC/CSI sequences
            ["sk_t\x1B[3\x001mest_SECRET99", 'SECRET99'],
            ["sk_t\x1B[3\x7F1mest_SECRET99", 'SECRET99'],
            ["sk_t\x1B\x7F[31mest_SECRET99", 'SECRET99'],
            ["sk_t\x1B\x00[31mest_SECRET99", 'SECRET99'],
            ["sk_t\x1B\x1B[0m\x7F[est_SECRET99", 'SECRET99'],
            ["sk_t\x1B\x1B[0m\x00[est_SECRET99", 'SECRET99'],
            ["HMAC-SHA\x1B[3\x001m256 mykey:SECRET99", 'SECRET99'],
            ["HMAC-SHA\x1B\x7F[256 mykey:SECRET99", 'SECRET99'],
            // [H-04] Digest scheme & RFC 9110 comma-separated auth-params (including obs-fold & ANSI split)
            ['Authorization: Digest username="alice", realm="Paymos", nonce="n1", response="SECRET99"', 'SECRET99'],
            ["Authorization: Digest username=\"alice\",\r\n response=\"SECRET99\"", 'SECRET99'],
            ["Authorization: Dig\x1B[31mest username=\"alice\", \x1B[31mresponse=\"SECRET99\"", 'SECRET99'],
            ['Authorization: Basic realm="Paymos", token="SECRET99"', 'SECRET99'],
            // [H-04] WWW-Authenticate trailing non-challenge parameters MUST be redacted even after allowed realm
            ['WWW-Authenticate: Basic realm="Paymos", secret="LEAK99"', 'LEAK99'],
            ['WWW-Authenticate: Basic realm = "Paymos", secret="LEAK99"', 'LEAK99'],
            ['WWW-Authenticate: Digest realm="Paymos", qop="auth", response="LEAK99"', 'LEAK99'],
            ["WWW-Authenticate: Basic realm=\"Paymos\", \x1B[31msecret=\"LEAK99\"", 'LEAK99'],
            ["WWW-Authenticate: Digest realm=\"Paymos\", \x1B[31mresponse=\"LEAK99\"", 'LEAK99'],
            // [R2-H-02] Spaced multi-'=' (plain & ANSI)
            ['WWW-Authenticate: Basic realm = = "SECRET99"', 'SECRET99'],
            ['WWW-Authenticate: Basic realm = = SECRET99', 'SECRET99'],
            ['WWW-Authenticate: Basic realm == "SECRET99"', 'SECRET99'],
            ['Authorization: Basic realm = = "SECRET99"', 'SECRET99'],
            ["WWW-Authenticate: Basic re\x1B[31malm = = \"SECRET99\"", 'SECRET99'],
            ["WWW-Authenticate: Basic re\x1B[31malm = = SECRET99", 'SECRET99'],
            ["WWW-Authenticate: Basic re\x1B[31malm == \"SECRET99\"", 'SECRET99'],
            // [R2-H-02] BWS- and ';'-separated multi-params (plain & ANSI)
            ['Authorization: Basic realm="ok" id="SECRET99"', 'SECRET99'],
            ['Authorization: Basic realm="ok"; id="SECRET99"', 'SECRET99'],
            ['Authorization: Basic realm=ok id=SECRET99', 'SECRET99'],
            ['WWW-Authenticate: Basic realm="ok"; id="SECRET99"', 'SECRET99'],
            ['WWW-Authenticate: Basic realm="ok" id="SECRET99"', 'SECRET99'],
            ["Authorization: Ba\x1B[31msic realm=\"ok\" id=\"SECRET99\"", 'SECRET99'],
            ["Authorization: Ba\x1B[31msic realm=\"ok\"; id=\"SECRET99\"", 'SECRET99'],
            ["Authorization: Ba\x1B[31msic realm=ok id=SECRET99", 'SECRET99'],
            ["WWW-Authenticate: Ba\x1B[31msic realm=\"ok\"; id=\"SECRET99\"", 'SECRET99'],
            ["WWW-Authenticate: Ba\x1B[31msic realm=\"ok\" id=\"SECRET99\"", 'SECRET99'],
            // [R2-H-02] Post-[REDACTED] comma / semicolon / BWS auth-param continuation (plain & ANSI)
            ['Authorization: Basic [REDACTED], id="SECRET99"', 'SECRET99'],
            ['Authorization: Basic [REDACTED]; id="SECRET99"', 'SECRET99'],
            ['Authorization: Basic [REDACTED] id="SECRET99"', 'SECRET99'],
            ["Authorization: Ba\x1B[31msic [REDACTED], id=\"SECRET99\"", 'SECRET99'],
            ["Authorization: Ba\x1B[31msic [REDACTED]; id=\"SECRET99\"", 'SECRET99'],
            ["Authorization: Ba\x1B[31msic [REDACTED] id=\"SECRET99\"", 'SECRET99'],
            // [R2-H-03] Long (>256 byte) re-fused OSC/DCS/APC string escapes & embedded SGR CSI
            ["sk_te\x1B\x1B[0m]0;" . str_repeat('x', 300) . "\x07st_SECRET99", 'SECRET99'],
            ["sk_te\x1B\x1B[0mP" . str_repeat('x', 300) . "\x1B\\st_SECRET99", 'SECRET99'],
            ["sk_te\x1B\x1B[0m_" . str_repeat('x', 300) . "\x1B\\st_SECRET99", 'SECRET99'],
            ["sk_te\x1B\x1B[0m]0;x\x1B[0m\x07st_SECRET99", 'SECRET99'],
        ];

        foreach ($mustRedact as [$raw, $forbidden]) {
            $out = PaymosRedactor::redactSecrets($raw);
            self::assertStringNotContainsString("\x1B", $out);
            self::assertStringNotContainsString("\xC2\x9B", $out);
            self::assertStringNotContainsString($forbidden, $out, 'Leaked fragment on: ' . bin2hex($raw));
            self::assertStringContainsString(PaymosRedactor::REDACTED, $out);
        }

        // Strict zero-FP checks
        self::assertSame('pk_test_****', PaymosRedactor::redactSecrets('pk_test_****'));
        self::assertSame('key pk_test_****cdef ok', PaymosRedactor::redactSecrets('key pk_test_****cdef ok'));
        self::assertSame('v1":0123456789abcdef ', PaymosRedactor::redactSecrets("v1\":0123456789abcdef \x1B[0m"));
        self::assertSame('WWW-Authenticate: Basic realm="Paymos"', PaymosRedactor::redactSecrets('WWW-Authenticate: Basic realm="Paymos"'));
        self::assertSame('WWW-Authenticate: Basic realm = "Paymos"', PaymosRedactor::redactSecrets('WWW-Authenticate: Basic realm = "Paymos"'));
        self::assertSame('WWW-Authenticate: Basic realm = "Paymos"', PaymosRedactor::redactSecrets("WWW-Authenticate: Basic re\x1B[31malm = \"Paymos\""));
        self::assertSame('WWW-Authenticate: Basic realm="Paymos" returned 401', PaymosRedactor::redactSecrets('WWW-Authenticate: Basic realm="Paymos" returned 401'));
        self::assertSame('WWW-Authenticate: Basic realm="Paymos" returned 401', PaymosRedactor::redactSecrets("WWW-Authenticate: Ba\x1B[31msic realm=\"Paymos\" returned 401"));
        self::assertSame('Authorization: Basic [REDACTED] returned 401', PaymosRedactor::redactSecrets('Authorization: Basic [REDACTED] returned 401'));
        self::assertSame('WWW-Authenticate: HMAC-SHA256 realm="paymos-webhook"', PaymosRedactor::redactSecrets('WWW-Authenticate: HMAC-SHA256 realm="paymos-webhook"'));
        self::assertSame(
            'WWW-Authenticate: Digest realm="Paymos", qop="auth", nonce="1234", algorithm="SHA-256"',
            PaymosRedactor::redactSecrets('WWW-Authenticate: Digest realm="Paymos", qop="auth", nonce="1234", algorithm="SHA-256"')
        );
        self::assertSame('inv_orders_live_1', PaymosRedactor::redactSecrets('inv_orders_live_1'));
    }

    public function testLinearTimingBenchmarks(): void
    {
        // 64K backslashes
        $t0 = hrtime(true);
        $outBs = PaymosRedactor::redactSecrets(str_repeat('\\', 64000) . 'n');
        $bsMs = (hrtime(true) - $t0) / 1_000_000.0;
        self::assertSame(64001, strlen($outBs));
        self::assertLessThan(500.0, $bsMs, "64K backslashes took {$bsMs}ms");

        // 1 MiB CSI floods
        foreach ([
            'sgr_1mib'       => str_repeat("\x1B[31m", 210000),
            'aborted_1mib'   => str_repeat("\x1B[", 524288),
            'vt500_del_1mib' => str_repeat("\x1B\x7F[3\x001m", 131072),
        ] as $label => $flood) {
            $tStart = hrtime(true);
            $out = PaymosRedactor::redactSecrets($flood);
            $ms = (hrtime(true) - $tStart) / 1_000_000.0;
            self::assertSame('', $out, $label);
            self::assertLessThan(1500.0, $ms, "{$label} took {$ms}ms");
        }

        // Backslash-quote & refused-OSC runs O(N)
        $bearerWord = 'Bea' . 'rer';
        foreach ([
            'auth_realm_bs_16k'    => 'Authorization: Basic realm=\"' . str_repeat('\\', 16000) . '\"',
            'nfa_bearer_bs_16k'    => "Authorization: \x1B[31m" . $bearerWord . ' \"' . str_repeat('\\', 16000) . '\"',
            'v1_bs_quote_16k'      => str_repeat('\\"', 16000) . 'Z',
            'refused_osc_16k'      => str_repeat("\x1B\x1B[0m]0;x", 16000),
        ] as $label => $payload) {
            $tStart = hrtime(true);
            $out = PaymosRedactor::redactSecrets($payload);
            $ms = (hrtime(true) - $tStart) / 1_000_000.0;
            self::assertIsString($out);
            self::assertLessThan(500.0, $ms, "{$label} took {$ms}ms");
        }
    }

    public function testProblemDetailsSecurityHeadersAndRedaction(): void
    {
        $secret = implode('_', ['whsec', 'problem', 'secret99']);
        $prob = new PaymosProblemDetails(
            401,
            'invalid_signature',
            "Rejected secret {$secret}",
            'Unauthorized',
            null,
            null,
            [],
            [
                'WWW-Authenticate' => PaymosProblemDetails::CANONICAL_WWW_AUTHENTICATE,
                'Authorization'    => 'HMAC-SHA256 pk_test_x:should_be_stripped',
            ],
            null,
            null,
            [$secret]
        );

        $headers = $prob->getHeaders();
        self::assertSame('application/problem+json; charset=utf-8', $headers['Content-Type']);
        self::assertSame('nosniff', $headers['X-Content-Type-Options']);
        self::assertSame('no-store', $headers['Cache-Control']);
        self::assertSame(PaymosProblemDetails::CANONICAL_WWW_AUTHENTICATE, $headers['WWW-Authenticate']);
        self::assertArrayNotHasKey('Authorization', $headers);
        self::assertStringNotContainsString($secret, $prob->toJson());
        self::assertStringNotContainsString($secret, json_encode($prob->__debugInfo(), JSON_THROW_ON_ERROR));
    }
}
