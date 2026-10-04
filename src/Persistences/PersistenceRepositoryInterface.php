<?php

declare(strict_types=1);

namespace CrveniZmaj\SentinelAuth\Persistences;

interface PersistenceRepositoryInterface
{
    /**
     * Vraća user_id povezan sa datim persistence kodom, ili null ako kod
     * ne postoji / je nevažeći / je istekao.
     */
    public function check(string $code): ?int;

    /**
     * Kreira novi persistence zapis za korisnika i vraća generisani kod
     * (ovaj kod se sprema u cookie/session na strani aplikacije).
     */
    public function persist(int $userId): string;

    /**
     * Briše jedan persistence zapis (npr. logout sa jednog uređaja).
     */
    public function forget(string $code): void;

    /**
     * Briše SVE persistence zapise korisnika (npr. "logout everywhere",
     * promjena lozinke, sumnja na kompromitaciju naloga).
     */
    public function flush(int $userId): void;

    /**
     * Briše istekle persistence zapise (npr. iz cron-a) i vraća njihov broj.
     */
    public function removeExpired(): int;
}
