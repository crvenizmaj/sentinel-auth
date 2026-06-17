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
     * @param array<int,int> $thresholds
     */
    private function isBanThreshold(array $thresholds, int $attempts, int $banThreshold): bool
    {
        return $banThreshold > 0 && $attempts >= $banThreshold;
    }
}
