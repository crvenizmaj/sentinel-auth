<?php

declare(strict_types=1);

namespace CrveniZmaj\SentinelAuth\Hashing;

/**
 * Implementacija treba parametar sa lozinkom označiti sa #[\SensitiveParameter]
 * (atribut se ne nasljeđuje iz interfejsa), da lozinka ne uđe u stack trace.
 */
interface HasherInterface
{
    public function hash(#[\SensitiveParameter] string $value): string;

    public function check(#[\SensitiveParameter] string $value, string $hashedValue): bool;

    /**
     * Da li hash treba ponovo izračunati (npr. zastareli algoritam/cost).
     * Koristi se za "rehash on login" pattern.
     */
    public function needsRehash(string $hashedValue): bool;
}
