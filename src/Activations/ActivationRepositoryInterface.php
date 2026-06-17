<?php

declare(strict_types=1);

namespace CrveniZmaj\SentinelAuth\Activations;

interface ActivationRepositoryInterface
{
    /**
     * Kreira novi aktivacioni kod za korisnika i vraća ga.
     */
    public function create(int $userId): string;

    /**
     * Provjerava da li je dati kod važeći (postoji, nije istekao, nije već iskorišten)
     * za datog korisnika.
     */
    public function exists(int $userId, string $code): bool;

    /**
     * Označava kod kao iskorišten (kompletira aktivaciju). Vraća false ako
     * kod ne postoji/nije važeći.
     */
    public function complete(int $userId, string $code): bool;

    /**
     * Da li je korisnik već aktiviran (postoji completed=1 zapis).
     */
    public function completed(int $userId): bool;

    /**
     * Briše sve aktivacione kodove korisnika (npr. nakon uspješne aktivacije,
     * ili kad se ponovo pošalje email - invalidira stare kodove).
     */
    public function removeExpired(): int;

    public function flush(int $userId): void;
}
