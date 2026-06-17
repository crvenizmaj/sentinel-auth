<?php

declare(strict_types=1);

namespace VasaOrg\SentinelAuth\Checkpoints;

use VasaOrg\SentinelAuth\Users\UserInterface;

/**
 * Checkpoint se izvršava NAKON što je lozinka uspješno provjerena, ali PRIJE
 * nego što se login smatra konačno uspješnim. Baca AuthenticationException
 * (ili podklasu) ako login treba odbiti i iz nekog drugog razloga
 * (nalog nije aktiviran, throttling, itd.).
 */
interface CheckpointInterface
{
    /**
     * @throws \VasaOrg\SentinelAuth\Exceptions\AuthenticationException
     */
    public function check(UserInterface $user, string $ip): void;
}
