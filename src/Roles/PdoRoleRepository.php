<?php

declare(strict_types=1);

namespace CrveniZmaj\SentinelAuth\Roles;

use CrveniZmaj\SentinelAuth\Events\DispatcherInterface;

final class PdoRoleRepository implements RoleRepositoryInterface
{
    private readonly string $rolesTable;
    private readonly string $roleUsersTable;

    /**
     * @param array{roles_table?: string, role_users_table?: string} $config
     */
    public function __construct(
        private readonly \PDO $pdo,
        private readonly DispatcherInterface $dispatcher,
        array $config = [],
    ) {
        $this->rolesTable     = $config['roles_table'] ?? 'roles';
        $this->roleUsersTable = $config['role_users_table'] ?? 'role_users';
    }

    public function findById(int $id): ?RoleInterface
    {
        $stmt = $this->pdo->prepare(
            "SELECT * FROM {$this->rolesTable} WHERE id = :id LIMIT 1"
        );
        $stmt->execute(['id' => $id]);

        $row = $stmt->fetch(\PDO::FETCH_ASSOC);

        return $row === false ? null : $this->hydrate($row);
    }

    public function findBySlug(string $slug): ?RoleInterface
    {
        $stmt = $this->pdo->prepare(
            "SELECT * FROM {$this->rolesTable} WHERE slug = :slug LIMIT 1"
        );
        $stmt->execute(['slug' => $slug]);

        $row = $stmt->fetch(\PDO::FETCH_ASSOC);

        return $row === false ? null : $this->hydrate($row);
    }

    public function getRolesForUser(int $userId): array
    {
        $stmt = $this->pdo->prepare(
            "SELECT r.* FROM {$this->rolesTable} r
             INNER JOIN {$this->roleUsersTable} ru ON ru.role_id = r.id
             WHERE ru.user_id = :user_id"
        );
        $stmt->execute(['user_id' => $userId]);

        $roles = [];

        foreach ($stmt->fetchAll(\PDO::FETCH_ASSOC) as $row) {
            $roles[] = $this->hydrate($row);
        }

        return $roles;
    }

    public function assignRole(int $userId, int $roleId): void
    {
        // INSERT IGNORE - idempotentno, role_users ima composite PK (user_id, role_id)
        $stmt = $this->pdo->prepare(
            "INSERT IGNORE INTO {$this->roleUsersTable} (user_id, role_id, created_at, updated_at)
             VALUES (:user_id, :role_id, NOW(), NOW())"
        );
        $stmt->execute(['user_id' => $userId, 'role_id' => $roleId]);

        $this->dispatcher->fire('sentinel.role.assigned', [$userId, $roleId]);
    }

    public function removeRole(int $userId, int $roleId): void
    {
        $stmt = $this->pdo->prepare(
            "DELETE FROM {$this->roleUsersTable} WHERE user_id = :user_id AND role_id = :role_id"
        );
        $stmt->execute(['user_id' => $userId, 'role_id' => $roleId]);

        $this->dispatcher->fire('sentinel.role.removed', [$userId, $roleId]);
    }

    public function create(array $attributes): RoleInterface
    {
        $permissions = $attributes['permissions'] ?? [];

        $stmt = $this->pdo->prepare(
            "INSERT INTO {$this->rolesTable} (slug, name, permissions, created_at, updated_at)
             VALUES (:slug, :name, :permissions, NOW(6), NOW(6))"
        );
        $stmt->execute([
            'slug'        => $attributes['slug'],
            'name'        => $attributes['name'],
            'permissions' => json_encode($permissions, JSON_THROW_ON_ERROR),
        ]);

        $role = $this->findById((int) $this->pdo->lastInsertId());

        if ($role === null) {
            throw new \RuntimeException('Rola nije pronađena nakon kreiranja - neočekivano stanje.');
        }

        return $role;
    }

    public function update(RoleInterface $role, array $attributes): RoleInterface
    {
        $sets   = [];
        $values = ['id' => $role->getRoleId()];

        foreach (['slug', 'name'] as $field) {
            if (array_key_exists($field, $attributes)) {
                $sets[]         = "{$field} = :{$field}";
                $values[$field] = $attributes[$field];
            }
        }

        if (array_key_exists('permissions', $attributes)) {
            $sets[]                = 'permissions = :permissions';
            $values['permissions'] = json_encode($attributes['permissions'], JSON_THROW_ON_ERROR);
        }

        if ($sets === []) {
            return $role;
        }

        $setList = implode(', ', $sets);

        $stmt = $this->pdo->prepare(
            "UPDATE {$this->rolesTable} SET {$setList} WHERE id = :id"
        );
        $stmt->execute($values);

        $updated = $this->findById($role->getRoleId());

        if ($updated === null) {
            throw new \RuntimeException('Rola nije pronađena nakon update-a - neočekivano stanje.');
        }

        return $updated;
    }

    /**
     * @param array<string,mixed> $row
     */
    private function hydrate(array $row): RoleInterface
    {
        $permissionsRaw = $row['permissions'] ?? null;

        $permissions = [];

        if (is_string($permissionsRaw) && $permissionsRaw !== '') {
            /** @var array<string,bool>|null $decoded */
            $decoded = json_decode($permissionsRaw, true);

            if (is_array($decoded)) {
                $permissions = $decoded;
            }
        }

        return new GenericRole($row, $permissions);
    }
}
