<?php

declare(strict_types=1);

namespace CrveniZmaj\SentinelAuth\Exceptions;

final class ThrottlingException extends AuthenticationException
{
    public function __construct(
        public readonly int $retryAfterSeconds,
        string $reason,
    ) {
        parent::__construct($reason);
    }
}
