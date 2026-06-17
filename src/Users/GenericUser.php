<?php

declare(strict_types=1);

namespace CrveniZmaj\SentinelAuth\Users;

/**
 * Immutable DTO. Repozitorij ga konstruiše iz reda baze; svaka promjena
 * (npr. recordLogin, update permisija) ide kroz repozitorij koji vraća
 * novu instancu - ovo izbjegava "stale object" probleme koji su česti
 * sa Eloquent modelima koji se drže u memoriji kroz cijeli request.
 */
final class GenericUser implements UserInterface
{
    /**
     * @param array<string,mixed> $attributes Sve kolone iz `users` tabele (kako su pročitane iz baze)
     * @param array<string,bool>  $permissions Već spojene permisije (user + role), JSON-decoded
     */
    public function __construct(
        private readonly array $attributes,
        private readonly array $permissions,
    ) {
    }

    public function getUserId(): int
    {
        return (int) $this->attributes['id'];
    }

    public function getUserLogin(): string
    {
        return (string) $this->attributes['email'];
    }

    public function getUserPassword(): string
    {
        return (string) $this->attributes['password'];
    }

    public function getPermissions(): array
    {
        return $this->permissions;
    }

    public function getAttributes(): array
    {
        return $this->attributes;
    }
}
