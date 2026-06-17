<?php

declare(strict_types=1);

namespace CrveniZmaj\SentinelAuth\Hashing;

interface HasherInterface
{
    public function hash(string $value): string;

    public function check(string $value, string $hashedValue): bool;

    /**
     * Da li hash treba ponovo izračunati (npr. zastareli algoritam/cost).
     * Koristi se za "rehash on login" pattern.
     */
    public function needsRehash(string $hashedValue): bool;
}
