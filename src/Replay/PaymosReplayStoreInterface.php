<?php

declare(strict_types=1);

namespace Paymos\Flight\Replay;

/**
 * Atomic idempotency / replay protection store for verified Paymos webhook events.
 *
 * Keys are scoped as "<live|test>:<event_id>".
 * Lease tokens (128-bit random hex) bind each active acquisition so a stale worker
 * can never release a newer worker's active lease.
 */
interface PaymosReplayStoreInterface
{
    /**
     * Atomically record $key for $ttlSeconds with an optional caller-supplied lease token.
     *
     * @return bool true if acquired (fresh delivery), false if already seen (duplicate replay)
     */
    public function acquire(string $key, int $ttlSeconds, ?string $leaseToken = null): bool;

    /**
     * Release $key ONLY when $leaseToken matches the currently stored lease token.
     */
    public function release(string $key, ?string $leaseToken = null): void;
}
