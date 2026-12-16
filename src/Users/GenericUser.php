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
     * @param array<string,bool>  $permissions Direktne permisije iz users.permissions, bez rola
     *                                         (spajanje sa rolama radi Sentinel::can())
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

    /**
     * Vrijednost kolone iz `users` tabele, ili null ako kolona ne postoji.
     * Lozinka je izuzeta - do nje se dolazi samo kroz getUserPassword().
     */
    public function get(string $key): mixed
    {
        if ($key === 'password') {
            return null;
        }

        return $this->attributes[$key] ?? null;
    }

    /**
     * Omogućava $user->first_name i {{ user.first_name }} u Twigu.
     */
    public function __get(string $key): mixed
    {
        return $this->get($key);
    }

    public function __isset(string $key): bool
    {
        return $this->get($key) !== null;
    }

    /**
     * var_dump()/print_r() (i debug alati koji ih koriste) ne prikazuju hash lozinke.
     *
     * @return array<string,mixed>
     */
    public function __debugInfo(): array
    {
        $attributes = $this->attributes;

        if (array_key_exists('password', $attributes)) {
            $attributes['password'] = '***';
        }

        return ['attributes' => $attributes, 'permissions' => $this->permissions];
    }
}
