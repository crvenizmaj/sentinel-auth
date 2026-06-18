<?php

declare(strict_types=1);

namespace CrveniZmaj\SentinelAuth\Hashing;

/**
 * Argon2id je default (OWASP preporuka za nove sisteme, PHP 7.3+).
 * Originalni Sentinel NativeHasher koristi bcrypt (PASSWORD_DEFAULT u
 * starijim PHP verzijama); ovo svjesno mijenjamo jer gradimo od nule.
 *
 * Detaljnija "rehash on login" logika (provjera + tihi update u bazi)
 * ide u sigurnosni sloj (drugi korak) - ova klasa samo eksponuje
 * needsRehash() koji taj sloj koristi.
 */
final class NativeHasher implements HasherInterface
{
    /**
     * Napomena: PHP je u jednom trenutku promijenio password_* algoritam
     * konstante iz int u string|null (PASSWORD_BCRYPT je danas '2y',
     * PASSWORD_ARGON2ID je 'argon2id', PASSWORD_DEFAULT je null) - tip
     * ovdje mora pratiti string|int|null da odgovara stvarnom ponašanju
     * password_hash()/password_needs_rehash() potpisa, ne stariju
     * pretpostavku da su to int enumi.
     *
     * @param array<string,mixed> $options npr. ['memory_cost' => ..., 'time_cost' => ..., 'threads' => ...]
     */
    public function __construct(
        private readonly string|int|null $algo = \PASSWORD_ARGON2ID,
        private readonly array $options = [],
    ) {
    }

    public function hash(string $value): string
    {
        $hashed = password_hash($value, $this->algo, $this->options);

        if ($hashed === false) {
            throw new \RuntimeException('password_hash() nije uspio.');
        }

        return $hashed;
    }

    public function check(string $value, string $hashedValue): bool
    {
        if ($hashedValue === '') {
            return false;
        }

        return password_verify($value, $hashedValue);
    }

    public function needsRehash(string $hashedValue): bool
    {
        return password_needs_rehash($hashedValue, $this->algo, $this->options);
    }
}
