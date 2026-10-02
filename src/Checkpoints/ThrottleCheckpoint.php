<?php

declare(strict_types=1);

namespace CrveniZmaj\SentinelAuth\Checkpoints;

use CrveniZmaj\SentinelAuth\Exceptions\ThrottlingException;
use CrveniZmaj\SentinelAuth\Throttling\ThrottleRepositoryInterface;
use CrveniZmaj\SentinelAuth\Users\UserInterface;

/**
 * Napomena: ovaj checkpoint provjerava throttle za VEĆ IDENTIFIKOVANOG korisnika
 * (nakon uspješne provjere lozinke). Od v1.1.0 Sentinel::authenticate() istu
 * provjeru radi i PRIJE provjere lozinke, pa je checkpoint suvišan; zadržan je
 * radi postojećih konfiguracija koje ga navode.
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
