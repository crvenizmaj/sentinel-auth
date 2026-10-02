<?php

declare(strict_types=1);

namespace CrveniZmaj\SentinelAuth\Roles;

interface RoleRepositoryInterface
{
    public function findById(int $id): ?RoleInterface;

    public function findBySlug(string $slug): ?RoleInterface;

    /**
     * Sve role, poredane po id-u.
     *
     * @return list<RoleInterface>
     */
    public function all(): array;

    /**
     * Sve role dodijeljene korisniku (preko role_users pivot tabele).
     *
     * @return list<RoleInterface>
     */
    public function getRolesForUser(int $userId): array;

    /**
     * Dodjeljuje rolu korisniku (idempotentno - ako veza već postoji, ne radi ništa).
     */
    public function assignRole(int $userId, int $roleId): void;

    /**
     * Uklanja rolu od korisnika.
     */
    public function removeRole(int $userId, int $roleId): void;

    /**
     * Postavlja role korisnika tačno na datu listu: uklanja one kojih nema
     * u listi i dodjeljuje one koje nedostaju. Nepostojeće role se preskaču.
     *
     * @param list<int> $roleIds
     */
    public function syncRoles(int $userId, array $roleIds): void;

    /**
     * @param array{slug: string, name: string, permissions?: array<string,bool>} $attributes
     */
    public function create(array $attributes): RoleInterface;

    /**
     * @param array{slug?: string, name?: string, permissions?: array<string,bool>} $attributes
     */
    public function update(RoleInterface $role, array $attributes): RoleInterface;
}
