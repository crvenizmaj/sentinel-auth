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
