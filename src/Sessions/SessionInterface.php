<?php

declare(strict_types=1);

namespace CrveniZmaj\SentinelAuth\Sessions;

/**
 * Apstrakcija za session storage koju Sentinel\Persistences\PdoPersistenceRepository
 * koristi za "remember me" / login persistenciju.
 *
 * Implementacije: NativeSession (PHP $_SESSION) ili MemcachedSession (direktan
 * Memcached klijent, bez session_set_save_handler).
 */
interface SessionInterface
{
    /**
     * Vraća vrijednost spremljenu pod ovim ključem, ili null ako ne postoji.
     */
    public function get(string $key): ?string;

    /**
     * Sprema vrijednost pod dati ključ.
     */
    public function put(string $key, string $value): void;

    /**
     * Uklanja vrijednost spremljenu pod dati ključ.
     */
    public function forget(string $key): void;

    /**
     * Daje sesiji novi ID i zadržava njene podatke, a stari ID poništava.
     * SessionGuard je poziva pri prijavi (zaštita od session fixation).
     */
    public function regenerate(): void;
}
