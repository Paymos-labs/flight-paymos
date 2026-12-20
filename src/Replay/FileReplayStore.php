<?php

declare(strict_types=1);

namespace Paymos\Flight\Replay;

use InvalidArgumentException;
use RuntimeException;

/**
 * Filesystem-backed atomic replay store using a 0700 directory, SHA-256 safe filenames,
 * 0600 entry files created under umask 0077, lstat/fstat inode & ownership verification,
 * exclusive flock() locking, <expiresAt>:<leaseToken> ownership checks, and bounded pruning.
 */
final class FileReplayStore implements PaymosReplayStoreInterface
{
    private const LEASE_TOKEN_RE = '/\A[A-Za-z0-9_-]{16,128}\z/';
    private const ENTRY_PAYLOAD_RE = '/\A([1-9][0-9]{0,12}):([A-Za-z0-9_-]{16,128})\z/';
    private const S_IFMT = 0170000;
    private const S_IFREG = 0100000;
    private const MAX_ORPHAN_RETRIES = 3;
    private const PERIODIC_PRUNE_LIMIT = 512;

    private string $directory;
    private int $maxEntries;
    private int $pruneInterval;
    private int $writesSincePrune = 0;

    /** @var callable(): int */
    private $clock;

    /**
     * @param (callable(): int)|null $clock
     * @throws InvalidArgumentException|RuntimeException
     */
    public function __construct(
        string $directory,
        ?callable $clock = null,
        int $maxEntries = 10000,
        int $pruneInterval = 100
    ) {
        if ($directory === '' || str_contains($directory, "\x00")) {
            throw new InvalidArgumentException('Replay store directory must be a non-empty valid path.');
        }
        if ($maxEntries < 1) {
            throw new InvalidArgumentException('maxEntries must be >= 1.');
        }
        if ($pruneInterval < 1) {
            throw new InvalidArgumentException('pruneInterval must be >= 1.');
        }

        $trimmed = rtrim($directory, "/\\");
        if ($trimmed === '') {
            throw new InvalidArgumentException('Replay store directory cannot be the filesystem root.');
        }

        if (is_link($trimmed)) {
            throw new InvalidArgumentException('Replay store directory must not be a symbolic link.');
        }

        $oldUmask = umask(0077);
        try {
            if (!is_dir($trimmed)) {
                if (!@mkdir($trimmed, 0700, true) && !is_dir($trimmed)) {
                    throw new RuntimeException('Unable to create Paymos replay store directory.');
                }
            }
            if (is_link($trimmed) || !is_dir($trimmed)) {
                throw new RuntimeException('Replay store directory is invalid or a symbolic link.');
            }
            @chmod($trimmed, 0700);
        } finally {
            umask($oldUmask);
        }

        $this->directory = $trimmed;
        $this->maxEntries = $maxEntries;
        $this->pruneInterval = $pruneInterval;
        $this->clock = $clock ?? static fn(): int => time();
    }

    public function getDirectory(): string
    {
        return $this->directory;
    }

    public function acquire(string $key, int $ttlSeconds, ?string $leaseToken = null): bool
    {
        if ($key === '' || $ttlSeconds < 1) {
            throw new InvalidArgumentException('Replay key must be non-empty and ttlSeconds must be >= 1.');
        }
        $token = self::normalizeLeaseToken($leaseToken);
        $this->assertSafeDirectory();

        $path = $this->pathForKey($key);
        $existedBefore = is_file($path);
        $now = ($this->clock)();

        $this->writesSincePrune++;
        if ($this->writesSincePrune >= $this->pruneInterval) {
            $this->writesSincePrune = 0;
            $this->pruneExpired($now, $path, false);
        }

        if (!$existedBefore) {
            $currentCount = $this->countLockFiles();
            if ($currentCount >= $this->maxEntries) {
                $this->pruneExpired($now, $path, true);
                if ($this->countLockFiles() >= $this->maxEntries) {
                    throw new RuntimeException('Paymos replay store capacity reached.');
                }
            }
        }

        for ($attempt = 0; $attempt < self::MAX_ORPHAN_RETRIES; $attempt++) {
            $fh = $this->openVerifiedFile($path, 'c+b');
            $locked = false;
            try {
                if (!flock($fh, LOCK_EX)) {
                    throw new RuntimeException('Unable to acquire exclusive flock on replay file.');
                }
                $locked = true;

                // Re-verify under LOCK_EX that the path was not unlinked/replaced while waiting on flock
                if (!$this->isLockedHandleBoundToPath($path, $fh)) {
                    continue;
                }

                $now = ($this->clock)();
                $stored = $this->readStoredEntry($fh);
                if ($stored !== null && $stored['expires_at'] > $now) {
                    return false;
                }

                $payload = ($now + $ttlSeconds) . ':' . $token;
                $this->writeLockedPayload($fh, $payload);

                return true;
            } finally {
                if ($locked) {
                    flock($fh, LOCK_UN);
                }
                fclose($fh);
            }
        }

        throw new RuntimeException('Replay lock file was unlinked concurrently while acquiring lock.');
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

    /**
     * Atomically expire the entry under LOCK_EX ONLY when $leaseToken matches the stored lease token.
     */
    public function release(string $key, ?string $leaseToken = null): void
    {
        if ($key === '' || $leaseToken === null || $leaseToken === '') {
            return;
        }
        $this->assertSafeDirectory();

        $path = $this->pathForKey($key);
        for ($attempt = 0; $attempt < self::MAX_ORPHAN_RETRIES; $attempt++) {
            clearstatcache(true, $path);
            if (is_link($path)) {
                throw new RuntimeException('Replay store entry must not be a symbolic link.');
            }
            if (!is_file($path)) {
                return;
            }

            try {
                $fh = $this->openVerifiedFile($path, 'r+b');
            } catch (RuntimeException $e) {
                clearstatcache(true, $path);
                if (!is_link($path) && !is_file($path)) {
                    return;
                }

                throw $e;
            }

            $locked = false;
            try {
                if (!flock($fh, LOCK_EX)) {
                    throw new RuntimeException('Unable to acquire exclusive flock while releasing replay entry.');
                }
                $locked = true;

                // Re-verify under LOCK_EX that path still refers to the locked inode
                if (!$this->isLockedHandleBoundToPath($path, $fh)) {
                    continue;
                }

                $stored = $this->readStoredEntry($fh);
                if ($stored === null) {
                    return;
                }
                if (hash_equals($stored['token'], $leaseToken)) {
                    $this->writeLockedPayload($fh, '0:released');
                }

                return;
            } finally {
                if ($locked) {
                    flock($fh, LOCK_UN);
                }
                fclose($fh);
            }
        }
    }

    /**
     * Sweep removing expired lock files under LOCK_EX|LOCK_NB (unlinking while holding LOCK_EX
     * to prevent unlink-after-unlock races). Periodic sweeps check at most 512 files; capacity-
     * exhaustion sweeps pass $fullScan = true to scan all lock files until expired entries are freed.
     */
    public function pruneExpired(?int $nowSeconds = null, ?string $skipPath = null, bool $fullScan = false): int
    {
        $this->assertSafeDirectory();
        $now = $nowSeconds ?? ($this->clock)();
        $files = @glob($this->directory . DIRECTORY_SEPARATOR . '*.lock');
        if (!is_array($files) || $files === []) {
            return 0;
        }

        $removed = 0;
        $checked = 0;
        foreach ($files as $file) {
            if (!$fullScan && $checked >= self::PERIODIC_PRUNE_LIMIT) {
                break;
            }
            $checked++;
            if ($skipPath !== null && $file === $skipPath) {
                continue;
            }
            if (is_link($file) || !is_file($file)) {
                continue;
            }
            $fh = @fopen($file, 'r+b');
            if ($fh === false) {
                continue;
            }
            $locked = false;
            try {
                if (flock($fh, LOCK_EX | LOCK_NB)) {
                    $locked = true;
                    if ($this->isLockedHandleBoundToPath($file, $fh)) {
                        $stored = $this->readStoredEntry($fh);
                        if ($stored === null || $stored['expires_at'] <= $now) {
                            // Unlink WHILE STILL HOLDING LOCK_EX so no concurrent acquirer can race in between
                            if (!is_link($file) && @unlink($file)) {
                                $removed++;
                            }
                        }
                    }
                }
            } finally {
                if ($locked) {
                    flock($fh, LOCK_UN);
                }
                fclose($fh);
            }
        }

        return $removed;
    }

    private function countLockFiles(): int
    {
        $files = @glob($this->directory . DIRECTORY_SEPARATOR . '*.lock');

        return is_array($files) ? count($files) : 0;
    }

    /**
     * @throws RuntimeException
     */
    private function assertSafeDirectory(): void
    {
        clearstatcache(true, $this->directory);
        if (is_link($this->directory) || !is_dir($this->directory)) {
            throw new RuntimeException('Replay store directory is missing or a symbolic link.');
        }
        if (function_exists('posix_geteuid')) {
            $stat = @lstat($this->directory);
            if (!is_array($stat) || ($stat['uid'] ?? -1) !== posix_geteuid()) {
                throw new RuntimeException('Replay store directory ownership verification failed.');
            }
        }
    }

    /**
     * Open a regular non-symlink replay entry under umask 0077 and verify lstat/fstat inode & ownership.
     *
     * @return resource
     * @throws RuntimeException
     */
    private function openVerifiedFile(string $path, string $mode)
    {
        clearstatcache(true, $path);
        if (is_link($path)) {
            throw new RuntimeException('Replay store entry must not be a symbolic link.');
        }

        $oldUmask = umask(0077);
        try {
            $fh = @fopen($path, $mode);
        } finally {
            umask($oldUmask);
        }
        if ($fh === false) {
            throw new RuntimeException('Unable to open Paymos replay lock file.');
        }

        $lstat = @lstat($path);
        $fstat = @fstat($fh);
        if (!is_array($lstat) || !is_array($fstat)) {
            fclose($fh);

            throw new RuntimeException('Unable to stat Paymos replay lock file.');
        }

        $isRegular = ((int) ($fstat['mode'] ?? 0) & self::S_IFMT) === self::S_IFREG;
        $singleLink = ((int) ($fstat['nlink'] ?? 0)) === 1;
        $sameDevice = ($lstat['dev'] ?? null) === ($fstat['dev'] ?? null);
        $sameInode = ($lstat['ino'] ?? null) === ($fstat['ino'] ?? null);
        $ownerOk = !function_exists('posix_geteuid') || (($fstat['uid'] ?? -1) === posix_geteuid());

        if (!$isRegular || !$singleLink || !$sameDevice || !$sameInode || !$ownerOk) {
            fclose($fh);

            throw new RuntimeException('Replay lock file failed inode, link-count, or ownership verification.');
        }

        // Only normalize mode AFTER lstat/fstat verification succeeds
        if ((((int) ($fstat['mode'] ?? 0)) & 0777) !== 0600) {
            @chmod($path, 0600);
        }

        return $fh;
    }

    /**
     * Verify under LOCK_EX that the open handle still corresponds to the non-symlink path on disk
     * (regular file, nlink === 1, matching dev/ino, current process UID).
     *
     * @param resource $fh
     */
    private function isLockedHandleBoundToPath(string $path, $fh): bool
    {
        clearstatcache(true, $path);
        if (is_link($path)) {
            return false;
        }
        $lstat = @lstat($path);
        $fstat = @fstat($fh);
        if (!is_array($lstat) || !is_array($fstat)) {
            return false;
        }

        $isRegular = ((int) ($fstat['mode'] ?? 0) & self::S_IFMT) === self::S_IFREG;
        $singleLink = ((int) ($fstat['nlink'] ?? 0)) === 1;
        $sameDevice = ($lstat['dev'] ?? null) === ($fstat['dev'] ?? null);
        $sameInode = ($lstat['ino'] ?? null) === ($fstat['ino'] ?? null);
        $ownerOk = !function_exists('posix_geteuid') || (($fstat['uid'] ?? -1) === posix_geteuid());

        return $isRegular && $singleLink && $sameDevice && $sameInode && $ownerOk;
    }

    /**
     * @param resource $fh
     * @return array{expires_at:int, token:string}|null
     */
    private function readStoredEntry($fh): ?array
    {
        if (!rewind($fh)) {
            return null;
        }
        $raw = stream_get_contents($fh, 256);
        if (!is_string($raw)) {
            return null;
        }
        $trimmed = trim($raw);
        if (preg_match(self::ENTRY_PAYLOAD_RE, $trimmed, $m) !== 1) {
            return null;
        }

        return [
            'expires_at' => (int) $m[1],
            'token'      => $m[2],
        ];
    }

    /**
     * @param resource $fh
     * @throws RuntimeException
     */
    private function writeLockedPayload($fh, string $payload): void
    {
        if (!ftruncate($fh, 0)) {
            throw new RuntimeException('Failed to truncate Paymos replay lock file.');
        }
        if (!rewind($fh)) {
            throw new RuntimeException('Failed to rewind Paymos replay lock file.');
        }
        $expectedLen = strlen($payload);
        $written = fwrite($fh, $payload);
        if (!is_int($written) || $written !== $expectedLen) {
            throw new RuntimeException('Short write while persisting Paymos replay lock entry.');
        }
        if (!fflush($fh)) {
            throw new RuntimeException('Failed to flush Paymos replay lock file.');
        }
    }

    private function pathForKey(string $key): string
    {
        return $this->directory . DIRECTORY_SEPARATOR . hash('sha256', $key) . '.lock';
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
