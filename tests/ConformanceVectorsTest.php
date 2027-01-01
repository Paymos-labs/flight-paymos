<?php

declare(strict_types=1);

namespace Paymos\Flight\Tests;

use Paymos\Flight\PaymosProblemDetails;
use Paymos\Flight\PaymosSigner;
use Paymos\Flight\PaymosWebhookVerifier;
use PHPUnit\Framework\TestCase;

/**
 * Pins and verifies ALL 20/20 canonical Paymos SDK conformance vectors from
 * tests/fixtures/contract.json (SHA-256 verified), plus RFC 9457 ProblemDetails vectors.
 */
final class ConformanceVectorsTest extends TestCase
{
    private const CONTRACT_SHA256 = 'd1f162106fe7583f1843b197f37bc652bc36513d619b1eafef6dc38f5a7bf975';

    /** @var array<string, mixed> */
    private array $contract;

    protected function setUp(): void
    {
        $path = __DIR__ . '/fixtures/contract.json';
        self::assertFileExists($path);
        $raw = file_get_contents($path);
        self::assertIsString($raw);
        self::assertSame(self::CONTRACT_SHA256, hash('sha256', str_replace("\r\n", "\n", $raw)));

        $decoded = json_decode($raw, true, 64, JSON_THROW_ON_ERROR);
        self::assertIsArray($decoded);
        $this->contract = $decoded;
    }

    public function testPostSigningVector(): void
    {
        $v = $this->contract['vectors']['post_signing'];
        $signed = PaymosSigner::signRequest(
            $v['api_key'],
            $v['api_secret'],
            $v['timestamp'],
            $v['method'],
            $v['path'],
            $v['query'],
            $v['body']
        );

        self::assertSame($v['body_sha256'], $signed['body_hash']);
        self::assertSame('AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=', $signed['signature']);
        self::assertSame($v['signature'], $signed['signature']);
        self::assertSame($v['authorization'], $signed['authorization']);
        self::assertSame($v['authorization'], $signed['headers']['Authorization']);
        self::assertSame($v['timestamp'], $signed['headers']['X-Request-Timestamp']);
    }

    public function testPostEmptyBodySigningVector(): void
    {
        $v = $this->contract['vectors']['post_empty_body_signing'];
        $signed = PaymosSigner::signRequest(
            $v['api_key'],
            $v['api_secret'],
            $v['timestamp'],
            $v['method'],
            $v['path'],
            $v['query'],
            $v['body']
        );

        self::assertSame('', $signed['body_hash']);
        self::assertSame('3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=', $signed['signature']);
        self::assertSame($v['signature'], $signed['signature']);
        self::assertSame($v['authorization'], $signed['authorization']);
    }

    public function testGetQuerySigningVector(): void
    {
        $v = $this->contract['vectors']['get_query_signing'];

        $signedFromStr = PaymosSigner::signRequest(
            $v['api_key'],
            $v['api_secret'],
            $v['timestamp'],
            $v['method'],
            $v['path'],
            $v['query'],
            $v['body']
        );
        self::assertSame('O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=', $signedFromStr['signature']);
        self::assertSame($v['signature'], $signedFromStr['signature']);

        $signedFromMap = PaymosSigner::signRequest(
            $v['api_key'],
            $v['api_secret'],
            $v['timestamp'],
            $v['method'],
            $v['path'],
            [
                'status'     => ['paid_over', 'paid'],
                'project_id' => 'prj/a',
                'limit'      => 50,
            ],
            null
        );
        self::assertSame($v['signature'], $signedFromMap['signature']);
    }

    public function testCanonicalWebhookVector(): void
    {
        $v = $this->contract['vectors']['webhook'];

        $computed = PaymosWebhookVerifier::signPayload($v['secret'], $v['timestamp'], $v['raw_body']);
        self::assertSame('8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b', $computed);
        self::assertSame($v['signature'], $computed);

        $detail = PaymosWebhookVerifier::verifyDetailed(
            $v['raw_body'],
            $v['header'],
            $v['secret'],
            null,
            $v['tolerance_seconds'],
            $v['now']
        );
        self::assertTrue($detail['valid']);
        self::assertSame(1, $detail['matched_index']);
        self::assertSame(0, $detail['matched_secret_index']);
        self::assertSame(2, $detail['signature_count']);
        self::assertSame(0, $detail['skew_seconds']);

        $event = PaymosWebhookVerifier::verifyAndDecode(
            $v['raw_body'],
            $v['header'],
            $v['secret'],
            null,
            $v['tolerance_seconds'],
            $v['now'],
            true
        );
        self::assertSame('evt_123', $event['event_id']);
        self::assertSame('invoice.paid', $event['event_type']);
        self::assertSame(1, $event['version']);
        self::assertSame('inv_123', $event['data']['invoice_id']);
    }

    public function testAllSixteenTonWebhookVectors(): void
    {
        $ton = $this->contract['vectors']['ton_webhooks'];
        $vectors = $ton['vectors'];
        self::assertCount(16, $vectors);

        foreach ($vectors as $vec) {
            $event = PaymosWebhookVerifier::verifyAndDecode(
                $vec['raw_body'],
                $vec['header'],
                $ton['secret'],
                null,
                300,
                $ton['now'],
                true
            );
            self::assertSame($vec['event_id'], $event['event_id'], "Failed vector {$vec['name']}");
            self::assertSame($vec['event_type'], $event['event_type'], "Failed vector {$vec['name']}");
            self::assertSame($vec['version'], $event['version'], "Failed vector {$vec['name']}");

            foreach ($vec['expect'] as $check) {
                $cursor = $event['data'];
                foreach ($check['path'] as $segment) {
                    self::assertIsArray($cursor, "Vector {$vec['name']} path segment {$segment}");
                    self::assertArrayHasKey($segment, $cursor, "Vector {$vec['name']} missing {$segment}");
                    $cursor = $cursor[$segment];
                }
                self::assertSame($check['value'], $cursor, "Vector {$vec['name']} mismatch");
            }
        }
    }

    public function testProblemDetailsFlatAndMultiVectors(): void
    {
        $flatRaw = json_encode($this->contract['vectors']['problem_details']['flat'], JSON_THROW_ON_ERROR);
        $flat = PaymosProblemDetails::parseStrict($flatRaw, 409);
        self::assertNotNull($flat);
        self::assertSame('about:blank', $flat->getType());
        self::assertSame('Conflict', $flat->getTitle());
        self::assertSame(409, $flat->getStatus());
        self::assertSame('Conflict.', $flat->getDetail());
        self::assertSame('conflict', $flat->getCode());
        self::assertSame('client_request_id', $flat->getField());
        self::assertSame([], $flat->getFieldErrors());

        $multiRaw = json_encode($this->contract['vectors']['problem_details']['multi'], JSON_THROW_ON_ERROR);
        $multi = PaymosProblemDetails::parseStrict($multiRaw, 400);
        self::assertNotNull($multi);
        self::assertSame('about:blank', $multi->getType());
        self::assertSame(400, $multi->getStatus());
        self::assertSame('validation_failed', $multi->getCode());
        self::assertNull($multi->getField());
        $fieldErrs = $multi->getFieldErrors();
        self::assertCount(1, $fieldErrs);
        [$firstErr] = $fieldErrs;
        self::assertSame('field_required', $firstErr['code']);
        self::assertSame('address', $firstErr['field']);
        self::assertSame('Required.', $firstErr['message']);
    }
}
