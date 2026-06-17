<?php

declare(strict_types=1);

namespace CrveniZmaj\SentinelAuth\Events;

final class SimpleDispatcher implements DispatcherInterface
{
    /** @var array<string,list<callable(array<int,mixed>):void>> */
    private array $listeners = [];

    public function listen(string $event, callable $listener): void
    {
        $this->listeners[$event][] = $listener;
    }

    public function fire(string $event, array $payload = []): void
    {
        foreach ($this->listeners[$event] ?? [] as $listener) {
            $listener($payload);
        }
    }
}
