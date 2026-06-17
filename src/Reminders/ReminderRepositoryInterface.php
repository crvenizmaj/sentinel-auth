<?php

declare(strict_types=1);

namespace CrveniZmaj\SentinelAuth\Reminders;

interface ReminderRepositoryInterface
{
    /**
     * Kreira novi reset-lozinke kod za korisnika i vraća ga.
     */
    public function create(int $userId): string;

    /**
     * Provjerava da li je dati kod važeći (postoji, nije istekao, nije iskorišten).
     */
    public function exists(int $userId, string $code): bool;

    /**
     * Označava kod kao iskorišten. Pozivnik (Sentinel core) je odgovoran da
     * NAKON ovoga ažurira lozinku korisnika preko UserRepositoryInterface::update().
     *
     * Vraća false ako kod ne postoji/nije važeći.
     */
    public function complete(int $userId, string $code): bool;

    /**
     * Briše sve reminder zapise korisnika (npr. nakon uspješnog reseta,
     * ili invalidacija starih zahtjeva pri novom zahtjevu).
     */
    public function flush(int $userId): void;

    public function removeExpired(): int;
}
