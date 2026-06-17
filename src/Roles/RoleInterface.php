<?php

declare(strict_types=1);

namespace CrveniZmaj\SentinelAuth\Roles;

interface RoleInterface
{
    public function getRoleId(): int;

    public function getRoleSlug(): string;

    public function getRoleName(): string;

    /**
     * @return array<string,bool>
     */
    public function getPermissions(): array;
}
