<?php

declare(strict_types=1);

namespace CrveniZmaj\SentinelAuth\Roles;

use CrveniZmaj\SentinelAuth\Events\DispatcherInterface;
use CrveniZmaj\SentinelAuth\ValidatesIdentifier;

final class PdoRoleRepository implements RoleRepositoryInterface
{
    use ValidatesIdentifier;

    private readonly string $rolesTable;
    private readonly string $roleUsersTable;

    /**
     * Role po korisniku, da can()/inRole() ne idu u bazu pri svakoj provjeri.
     * Prazni se pri svakoj izmjeni rola kroz ovaj repozitorij. Izmjene iz
     * drugog procesa vidi tek nova instanca, što je pod PHP-FPM sljedeći zahtjev;
     * dugotrajni procesi (workeri) treba da prave instancu po poslu.
     *
     * @var array<int,list<RoleInterface>>
     */
    private array $rolesForUser = [];

    /**
     * @param array{roles_table?: string, role_users_table?: string} $config
     */
    public function __construct(
        private readonly \PDO $pdo,
        private readonly DispatcherInterface $dispatcher,
        array $config = [],
    ) {
        $this->rolesTable     = $this->validateIdentifier($config['roles_table'] ?? 'roles', 'roles table');
        $this->roleUsersTable = $this->validateIdentifier($config['role_users_table'] ?? 'role_users', 'role_users table');
    }

    public function findById(int $id): ?RoleInterface
    {
        if ($id <= 0) {
            return null;
        }

        $stmt = $this->pdo->prepare(
            "SELECT * FROM {$this->rolesTable} WHERE id = :id LIMIT 1"
        );
        $stmt->bindValue(':id', $id, \PDO::PARAM_INT);
        $stmt->execute();

        $row = $stmt->fetch(\PDO::FETCH_ASSOC);

        return $row === false ? null : $this->hydrate($row);
    }

    public function findBySlug(string $slug): ?RoleInterface
    {
        if ($slug === '') {
            return null;
        }

        $stmt = $this->pdo->prepare(
            "SELECT * FROM {$this->rolesTable} WHERE slug = :slug LIMIT 1"
        );
        $stmt->bindValue(':slug', $slug, \PDO::PARAM_STR);
        $stmt->execute();

        $row = $stmt->fetch(\PDO::FETCH_ASSOC);

        return $row === false ? null : $this->hydrate($row);
    }

    public function all(): array
    {
        $stmt = $this->pdo->prepare("SELECT * FROM {$this->rolesTable} ORDER BY id");
        $stmt->execute();

        $roles = [];

        foreach ($stmt->fetchAll(\PDO::FETCH_ASSOC) as $row) {
            $roles[] = $this->hydrate($row);
        }

        return $roles;
    }

    public function getRolesForUser(int $userId): array
    {
        if ($userId <= 0) {
            return [];
        }

        if (isset($this->rolesForUser[$userId])) {
            return $this->rolesForUser[$userId];
        }

        $stmt = $this->pdo->prepare(
            "SELECT r.* FROM {$this->rolesTable} r
             INNER JOIN {$this->roleUsersTable} ru ON ru.role_id = r.id
             WHERE ru.user_id = :user_id"
        );
        $stmt->bindValue(':user_id', $userId, \PDO::PARAM_INT);
        $stmt->execute();

        $roles = [];

        foreach ($stmt->fetchAll(\PDO::FETCH_ASSOC) as $row) {
            $roles[] = $this->hydrate($row);
        }

        return $this->rolesForUser[$userId] = $roles;
    }

    public function assignRole(int $userId, int $roleId): void
    {
        if ($userId <= 0 || $roleId <= 0) {
            throw new \InvalidArgumentException('userId i roleId moraju biti pozitivni cijeli brojevi.');
        }

        // INSERT IGNORE - idempotentno, role_users ima composite PK (user_id, role_id)
        $stmt = $this->pdo->prepare(
            "INSERT IGNORE INTO {$this->roleUsersTable} (user_id, role_id, created_at, updated_at)
             VALUES (:user_id, :role_id, NOW(), NOW())"
        );
        $stmt->bindValue(':user_id', $userId, \PDO::PARAM_INT);
        $stmt->bindValue(':role_id', $roleId, \PDO::PARAM_INT);
        $stmt->execute();

        unset($this->rolesForUser[$userId]);

        $this->dispatcher->fire('sentinel.role.assigned', [$userId, $roleId]);
    }

    public function removeRole(int $userId, int $roleId): void
    {
        if ($userId <= 0 || $roleId <= 0) {
            throw new \InvalidArgumentException('userId i roleId moraju biti pozitivni cijeli brojevi.');
        }

        $stmt = $this->pdo->prepare(
            "DELETE FROM {$this->roleUsersTable} WHERE user_id = :user_id AND role_id = :role_id"
        );
        $stmt->bindValue(':user_id', $userId, \PDO::PARAM_INT);
        $stmt->bindValue(':role_id', $roleId, \PDO::PARAM_INT);
        $stmt->execute();

        unset($this->rolesForUser[$userId]);

        $this->dispatcher->fire('sentinel.role.removed', [$userId, $roleId]);
    }

    public function syncRoles(int $userId, array $roleIds): void
    {
        if ($userId <= 0) {
            throw new \InvalidArgumentException('userId mora biti pozitivan cijeli broj.');
        }

        $wanted = array_values(array_unique(array_map('intval', $roleIds)));

        // Sve ili ništa - korisnik ne smije ostati sa pola rola ako upit padne.
        // Ako pozivalac već vodi transakciju, radimo unutar nje.
        $ownsTransaction = ! $this->pdo->inTransaction();

        if ($ownsTransaction) {
            $this->pdo->beginTransaction();
        }

        try {
            foreach ($this->getRolesForUser($userId) as $role) {
                if (! in_array($role->getRoleId(), $wanted, true)) {
                    $this->removeRole($userId, $role->getRoleId());
                }
            }

            foreach ($wanted as $roleId) {
                if ($this->findById($roleId) !== null) {
                    $this->assignRole($userId, $roleId);
                }
            }

            if ($ownsTransaction) {
                $this->pdo->commit();
            }
        } catch (\Throwable $e) {
            if ($ownsTransaction) {
                $this->pdo->rollBack();
            }

            throw $e;
        }
    }

    public function create(array $attributes): RoleInterface
    {
        if (! isset($attributes['slug'], $attributes['name'])
            || ! is_string($attributes['slug']) || $attributes['slug'] === ''
            || ! is_string($attributes['name']) || $attributes['name'] === ''
        ) {
            throw new \InvalidArgumentException('create() zahtijeva neprazan "slug" i "name".');
        }

        $permissions = $attributes['permissions'] ?? [];

        if (! is_array($permissions)) {
            throw new \InvalidArgumentException('"permissions" mora biti array<string,bool>.');
        }

        $stmt = $this->pdo->prepare(
            "INSERT INTO {$this->rolesTable} (slug, name, permissions, created_at, updated_at)
             VALUES (:slug, :name, :permissions, NOW(6), NOW(6))"
        );
        $stmt->bindValue(':slug', $attributes['slug'], \PDO::PARAM_STR);
        $stmt->bindValue(':name', $attributes['name'], \PDO::PARAM_STR);
        $stmt->bindValue(':permissions', json_encode($permissions, JSON_THROW_ON_ERROR), \PDO::PARAM_STR);
        $stmt->execute();

        $role = $this->findById((int) $this->pdo->lastInsertId());

        if ($role === null) {
            throw new \RuntimeException('Rola nije pronađena nakon kreiranja - neočekivano stanje.');
        }

        return $role;
    }

    public function update(RoleInterface $role, array $attributes): RoleInterface
    {
        $sets   = [];
        $types  = [];
        $values = ['id' => $role->getRoleId()];
        $types['id'] = \PDO::PARAM_INT;

        foreach (['slug', 'name'] as $field) {
            if (array_key_exists($field, $attributes)) {
                if (! is_string($attributes[$field]) || $attributes[$field] === '') {
                    throw new \InvalidArgumentException("\"{$field}\" mora biti neprazan string.");
                }
                $sets[]         = "{$field} = :{$field}";
                $values[$field] = $attributes[$field];
                $types[$field]  = \PDO::PARAM_STR;
            }
        }

        if (array_key_exists('permissions', $attributes)) {
            if (! is_array($attributes['permissions'])) {
                throw new \InvalidArgumentException('"permissions" mora biti array<string,bool>.');
            }
            $sets[]                  = 'permissions = :permissions';
            $values['permissions']   = json_encode($attributes['permissions'], JSON_THROW_ON_ERROR);
            $types['permissions']    = \PDO::PARAM_STR;
        }

        if ($sets === []) {
            return $role;
        }

        $setList = implode(', ', $sets);

        $stmt = $this->pdo->prepare(
            "UPDATE {$this->rolesTable} SET {$setList} WHERE id = :id"
        );

        foreach ($values as $key => $value) {
            $stmt->bindValue(":{$key}", $value, $types[$key]);
        }

        $stmt->execute();

        // Permisije ili slug role su se promijenili za sve njene korisnike.
        $this->rolesForUser = [];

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
        if (! isset($row['id'], $row['slug'], $row['name'])) {
            throw new \UnexpectedValueException('Red iz roles tabele nema očekivane kolone (id/slug/name).');
        }

        $permissionsRaw = $row['permissions'] ?? null;

        $permissions = [];

        if (is_string($permissionsRaw) && $permissionsRaw !== '') {
            try {
                /** @var mixed $decoded */
                $decoded = json_decode($permissionsRaw, true, flags: JSON_THROW_ON_ERROR);
            } catch (\JsonException) {
                // Neispravan JSON u koloni - ne padamo cijeli upit, tretiramo
                // kao da rola nema permisije (sigurnije od bacanja exception-a
                // koji bi srušio login flow zbog jednog korumpiranog reda).
                $decoded = [];
            }

            if (is_array($decoded)) {
                /** @var array<string,bool> $permissions */
                $permissions = array_filter(
                    $decoded,
                    static fn (mixed $v): bool => is_bool($v),
                );
            }
        }

        return new GenericRole($row, $permissions);
    }
}
