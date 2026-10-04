<?php

declare(strict_types=1);

namespace CrveniZmaj\SentinelAuth\Throttling;

/**
 * Threshold konfiguracija je array<int,int> = [broj_pokušaja => delay_u_sekundama],
 * npr. [5 => 60, 10 => 300, 20 => 3600] znači:
 *  - 5+ neuspješnih pokušaja -> 60s delay
 *  - 10+ -> 5min delay
 *  - 20+ -> 1h delay (i, ako je ban_threshold <= 20, trajni ban)
 *
 * Mora biti sortirano po ključu uzlazno (osigurava se u resolveDelay).
 */
trait ThresholdResolver
{
    /** Maksimalna dužina IP stringa koju prihvatamo (IPv6 max je 45 karaktera). */
    private const MAX_IP_LENGTH = 45;

    private function isValidIp(string $ip): bool
    {
        if ($ip === '' || strlen($ip) > self::MAX_IP_LENGTH) {
            return false;
        }

        return filter_var($ip, FILTER_VALIDATE_IP) !== false;
    }

    /**
     * @param array<int,int> $thresholds
     *
     * @return array<int,int>
     */
    private function validateThresholds(array $thresholds): array
    {
        foreach ($thresholds as $key => $value) {
            if (! is_int($key) || $key < 0 || ! is_int($value) || $value < 0) {
                throw new \InvalidArgumentException('Threshold konfiguracija mora biti array<non-negative-int, non-negative-int>.');
            }
        }

        return $thresholds;
    }

    /**
     * @param array<int,int> $thresholds
     */
    private function resolveDelaySeconds(array $thresholds, int $attempts): int
    {
        $delay = 0;

        ksort($thresholds);

        foreach ($thresholds as $threshold => $seconds) {
            if ($attempts >= $threshold) {
                $delay = $seconds;
            }
        }

        return $delay;
    }

    /**
     * Poruka o blokadi je ista za sve nivoe (global/ip/user), da se iz nje ne
     * može zaključiti da li nalog sa unesenim podacima postoji.
     */
    private function blockedMessage(int $retryAfterSeconds): string
    {
        $wait = match (true) {
            $retryAfterSeconds < 60   => max(1, $retryAfterSeconds) . ' s',
            $retryAfterSeconds < 3600 => (int) ceil($retryAfterSeconds / 60) . ' min',
            default                   => (int) ceil($retryAfterSeconds / 3600) . ' h',
        };

        return "Previše neuspješnih pokušaja prijave. Pokušajte ponovo za {$wait}.";
    }

    /**
     * @param array<int,int> $thresholds
     */
    private function isBanThreshold(array $thresholds, int $attempts, int $banThreshold): bool
    {
        return $banThreshold > 0 && $attempts >= $banThreshold;
    }
}
