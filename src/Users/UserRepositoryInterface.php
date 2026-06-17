<?php

declare(strict_types=1);

namespace CrveniZmaj\SentinelAuth\Users;

interface UserRepositoryInterface
{
    public function findById(int $id): ?UserInterface;

    /**
     * @param array{login?: string, email?: string} $credentials
     */
    public function findByCredentials(array $credentials): ?UserInterface;

    public function findByPersistenceCode(string $code): ?UserInterface;

    /**
     * Provjerava lozinku iz $credentials['password'] protiv hash-a korisnika.
     * Ako hash treba rehash (slabiji algoritam/cost), tiho ga ažurira u bazi.
     *
     * @param array{password: string} $credentials
     */
    public function validateCredentials(UserInterface $user, array $credentials): bool;

    /**
     * Bilježi vrijeme zadnjeg logina (kolona `last_login`).
     */
    public function recordLogin(UserInterface $user): bool;

    /**
     * @param array<string,mixed> $attributes Mora sadržavati 'email' i 'password' (plain text - hashuje se interno)
     */
    public function create(array $attributes): UserInterface;

    /**
     * @param array<string,mixed> $attributes Dijelovi za update; 'password' ako je prisutan, hashuje se interno
     */
    public function update(UserInterface $user, array $attributes): UserInterface;
}
