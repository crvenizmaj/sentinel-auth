<?php

declare(strict_types=1);

namespace CrveniZmaj\SentinelAuth\Checkpoints;

use CrveniZmaj\SentinelAuth\Activations\ActivationRepositoryInterface;
use CrveniZmaj\SentinelAuth\Exceptions\NotActivatedException;
use CrveniZmaj\SentinelAuth\Users\UserInterface;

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
