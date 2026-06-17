<?php

declare(strict_types=1);

namespace CrveniZmaj\SentinelAuth\Roles;

final class GenericRole implements RoleInterface
{
    /**
     * @param array<string,mixed> $attributes
     * @param array<string,bool>  $permissions
     */
    public function __construct(
        private readonly array $attributes,
        private readonly array $permissions,
    ) {
    }

    public function getRoleId(): int
    {
        return (int) $this->attributes['id'];
    }

    public function getRoleSlug(): string
    {
        return (string) $this->attributes['slug'];
    }

    public function getRoleName(): string
    {
        return (string) $this->attributes['name'];
    }

    public function getPermissions(): array
    {
        return $this->permissions;
    }
}
