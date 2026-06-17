<?php

declare(strict_types=1);

namespace CrveniZmaj\SentinelAuth\Checkpoints;

use CrveniZmaj\SentinelAuth\Exceptions\ThrottlingException;
use CrveniZmaj\SentinelAuth\Throttling\ThrottleRepositoryInterface;
use CrveniZmaj\SentinelAuth\Users\UserInterface;

/**
 * Napomena: ovaj checkpoint provjerava throttle za VEĆ IDENTIFIKOVANOG korisnika
 * (nakon uspješne provjere lozinke). Provjera za neidentifikovane pokušaje
 * (pogrešan email, ili pogrešna lozinka) se radi u Sentinel::authenticate()
 * PRIJE i NEZAVISNO od checkpointa, jer tada UserInterface ne postoji.
 */
final class ThrottleCheckpoint implements CheckpointInterface
{
    public function __construct(
        private readonly ThrottleRepositoryInterface $throttle,
    ) {
    }

    public function check(UserInterface $user, string $ip): void
    {
        $status = $this->throttle->check($user->getUserId(), $ip);

        if (! $status->allowed) {
            throw new ThrottlingException($status->retryAfterSeconds, $status->reason ?? 'Throttled.');
        }
    }
}
