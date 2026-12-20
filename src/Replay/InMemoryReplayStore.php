<?php

declare(strict_types=1);

namespace Paymos\Flight\Replay;

use InvalidArgumentException;

/**
 * Process-local TTL replay store with lease-token ownership checks and bounded FIFO eviction.
 */
final class InMemoryReplayStore implements PaymosReplayStoreInterface
{
    private const LEASE_TOKEN_RE = '/\A[A-Za-z0-9_-]{16,128}\z/';

    /** @var array<string, array{expires_at:int, token:string}> */
    private array $entries = [];

    private int $maxEntries;

    /** @var callable(): int */
    private $clock;

    /**
     * @param (callable(): int)|null $clock
     * @throws InvalidArgumentException
     */
    public function __construct(int $maxEntries = 10000, ?callable $clock = null)
    {
        if ($maxEntries < 1) {
            throw new InvalidArgumentException('maxEntries must be >= 1.');
        }
        $this->maxEntries = $maxEntries;
        $this->clock = $clock ?? static fn(): int => time();
    }

    public function acquire(string $key, int $ttlSeconds, ?string $leaseToken = null): bool
    {
        if ($key === '' || $ttlSeconds < 1) {
            throw new InvalidArgumentException('Replay key must be non-empty and ttlSeconds must be >= 1.');
        }
        $token = self::normalizeLeaseToken($leaseToken);

        $now = ($this->clock)();
        $existing = $this->entries[$key] ?? null;
        if ($existing !== null && $existing['expires_at'] > $now) {
            return false;
        }

        // Remove expired entry before re-inserting so re-acquired keys sit at the eviction tail
        if ($existing !== null) {
            unset($this->entries[$key]);
        }

        if (count($this->entries) >= $this->maxEntries) {
            $this->pruneExpired($now);
            if (count($this->entries) >= $this->maxEntries) {
                $oldestKey = array_key_first($this->entries);
                if ($oldestKey !== null) {
                    unset($this->entries[$oldestKey]);
                }
            }
        }

        $this->entries[$key] = [
            'expires_at' => $now + $ttlSeconds,
            'token'      => $token,
        ];

        return true;
    }

    /**
     * Convenience wrapper generating a 128-bit hex lease token and returning it on acquisition,
     * or null when the key is already actively leased.
     */
    public function acquireLease(string $key, int $ttlSeconds): ?string
    {
        $token = bin2hex(random_bytes(16));

        return $this->acquire($key, $ttlSeconds, $token) ? $token : null;
    }

    public function release(string $key, ?string $leaseToken = null): void
    {
        if ($key === '' || $leaseToken === null || $leaseToken === '') {
            return;
        }
        $existing = $this->entries[$key] ?? null;
        if ($existing === null) {
            return;
        }
        if (hash_equals($existing['token'], $leaseToken)) {
            unset($this->entries[$key]);
        }
    }

    public function count(): int
    {
        return count($this->entries);
    }

    private function pruneExpired(int $now): void
    {
        foreach ($this->entries as $k => $entry) {
            if ($entry['expires_at'] <= $now) {
                unset($this->entries[$k]);
            }
        }
    }

    /**
     * @throws InvalidArgumentException
     */
    private static function normalizeLeaseToken(?string $leaseToken): string
    {
        if ($leaseToken === null) {
            return bin2hex(random_bytes(16));
        }
        if (preg_match(self::LEASE_TOKEN_RE, $leaseToken) !== 1) {
            throw new InvalidArgumentException('Lease token must be 16..128 ASCII identifier characters.');
        }

        return $leaseToken;
    }
}
