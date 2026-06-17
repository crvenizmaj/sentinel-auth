<?php

declare(strict_types=1);

namespace CrveniZmaj\SentinelAuth\Users;

/**
 * Contract koji core (Sentinel.php, Checkpoints) koristi za "korisnika".
 * Implementacija (GenericUser) je plain DTO - ne zna ništa o bazi.
 */
interface UserInterface
{
    public function getUserId(): int;

    /** Email se koristi kao login identifikator. */
    public function getUserLogin(): string;

    public function getUserPassword(): string;

    /**
     * Sve permisije korisnika (direktno dodijeljene + naslijeđene od rola
     * se spajaju na nivou repozitorija/PermissionsTrait-a).
     *
     * @return array<string,bool>
     */
    public function getPermissions(): array;

    /**
     * Sirovi attributi (sve kolone iz `users` tabele) - koristi se za
     * schema-specific polja (display_name, avatar, itd.) koja core ne mora znati.
     *
     * @return array<string,mixed>
     */
    public function getAttributes(): array;
}
