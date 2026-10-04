<?php

declare(strict_types=1);

namespace CrveniZmaj\SentinelAuth\Tests;

use CrveniZmaj\SentinelAuth\Hashing\HasherInterface;
use CrveniZmaj\SentinelAuth\Hashing\NativeHasher;

/** NativeHasher koji broji skupe pozive (hash i check). */
final class CountingHasher implements HasherInterface
{
    public int $calls = 0;

    private readonly NativeHasher $inner;

    public function __construct()
    {
        $this->inner = new NativeHasher();
    }

    public function hash(string $value): string
    {
        $this->calls++;

        return $this->inner->hash($value);
    }

    public function check(string $value, string $hashedValue): bool
    {
        $this->calls++;

        return $this->inner->check($value, $hashedValue);
    }

    public function needsRehash(string $hashedValue): bool
    {
        return $this->inner->needsRehash($hashedValue);
    }
}
