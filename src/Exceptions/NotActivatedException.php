<?php

declare(strict_types=1);

namespace CrveniZmaj\SentinelAuth\Exceptions;

final class NotActivatedException extends AuthenticationException
{
    public function __construct(public readonly int $userId)
    {
        parent::__construct('Nalog nije aktiviran.');
    }
}
