<?php

declare(strict_types=1);

namespace CrveniZmaj\SentinelAuth\Throttling;

/**
 * Rezultat provjere throttle-a. `retryAfterSeconds` je 0 kad je $allowed true.
 */
final class ThrottleStatus
{
    private function __construct(
        public readonly bool $allowed,
        public readonly int $retryAfterSeconds,
        public readonly ?string $reason,
    ) {
    }

    public static function allowed(): self
    {
        return new self(true, 0, null);
    }

    public static function blocked(int $retryAfterSeconds, string $reason): self
    {
        return new self(false, $retryAfterSeconds, $reason);
    }
}
