<?php

declare(strict_types=1);

namespace CrveniZmaj\SentinelAuth\Events;

/**
 * Minimalni event dispatcher interfejs - Sentinel ovo koristi za
 * "sentinel.registered", "sentinel.activated", "sentinel.login", itd.
 */
interface DispatcherInterface
{
    /**
     * Registruje listener za dati event.
     *
     * @param string $event
     * @param callable(array<int,mixed>):void $listener
     */
    public function listen(string $event, callable $listener): void;

    /**
     * Pokreće sve listenere registrovane za dati event.
     *
     * @param array<int,mixed> $payload
     */
    public function fire(string $event, array $payload = []): void;
}
