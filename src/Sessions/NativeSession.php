<?php

declare(strict_types=1);

namespace CrveniZmaj\SentinelAuth\Sessions;

/**
 * Standardna PHP $_SESSION implementacija.
 *
 * Napomena: ako je session_set_save_handler() već registrovan na Memcached
 * negdje u bootstrap-u aplikacije, ova klasa radi transparentno (PHP session
 * API apstrahuje storage). Ako VAŠ Memcached pristup NIJE kroz standardni
 * session handler (npr. direktan Memcached::get/set sa svojim ključevima),
 * koristite MemcachedSession umjesto ove klase.
 */
final class NativeSession implements SessionInterface
{
    public function __construct(private readonly string $key = 'sentinel')
    {
        if (session_status() !== \PHP_SESSION_ACTIVE) {
            session_start();
        }
    }

    public function get(string $key): ?string
    {
        $value = $_SESSION[$this->key][$key] ?? null;

        return is_string($value) ? $value : null;
    }

    public function put(string $key, string $value): void
    {
        $_SESSION[$this->key][$key] = $value;
    }

    public function forget(string $key): void
    {
        unset($_SESSION[$this->key][$key]);
    }

    public function regenerate(): void
    {
        if (session_status() === \PHP_SESSION_ACTIVE) {
            session_regenerate_id(true);
        }
    }
}
