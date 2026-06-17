<?php

declare(strict_types=1);

namespace VasaOrg\SentinelAuth\Checkpoints;

use VasaOrg\SentinelAuth\Activations\ActivationRepositoryInterface;
use VasaOrg\SentinelAuth\Exceptions\NotActivatedException;
use VasaOrg\SentinelAuth\Users\UserInterface;

final class ActivationCheckpoint implements CheckpointInterface
{
    public function __construct(
        private readonly ActivationRepositoryInterface $activations,
    ) {
    }

    public function check(UserInterface $user, string $ip): void
    {
        if (! $this->activations->completed($user->getUserId())) {
            throw new NotActivatedException($user->getUserId());
        }
    }
}
