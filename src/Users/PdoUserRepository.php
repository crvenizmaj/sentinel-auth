<?php

declare(strict_types=1);

namespace CrveniZmaj\SentinelAuth\Users;

use CrveniZmaj\SentinelAuth\Events\DispatcherInterface;
use CrveniZmaj\SentinelAuth\Hashing\HasherInterface;

/**
 * PDO implementacija nad `users` tabelom.
 *
 * Schema razlike između CMS (`nnadmin`) i Auth Service (`auth_public`) baza
 * (npr. `email_ci`, `display_name`) se rješavaju kroz $config flagove -
 * ova klasa ne pretpostavlja "lowest common denominator" šemu, već
 * se ponaša drugačije zavisno od onoga što konkretna baza ima.
 *
 * Permisije: ova klasa radi SAMO sa `users.permissions` (JSON kolona).
 * Spajanje sa permisijama iz rola (role_users + roles.permissions) radi
 * PermissionsTrait/Sentinel core, koji poziva i RoleRepository - ovdje
 * se to svjesno ne radi da se izbjegne kružna zavisnost repozitorija.
 */
final class PdoUserRepository implements UserRepositoryInterface
{
    private readonly string $usersTable;
    private readonly string $persistencesTable;

    /** Da li `users` tabela ima generisanu `email_ci` kolonu (auth_public ima, nnadmin nema). */
    private readonly bool $hasEmailCi;

    /**
     * @param array{
     *     users_table?: string,
     *     persistences_table?: string,
     *     has_email_ci?: bool,
     * } $config
     */
    public function __construct(
        private readonly \PDO $pdo,
        private readonly HasherInterface $hasher,
        private readonly DispatcherInterface $dispatcher,
        array $config = [],
    ) {
        $this->usersTable        = $config['users_table'] ?? 'users';
        $this->persistencesTable = $config['persistences_table'] ?? 'persistences';
        $this->hasEmailCi        = $config['has_email_ci'] ?? false;
    }

    public function findById(int $id): ?UserInterface
    {
        $stmt = $this->pdo->prepare(
            "SELECT * FROM {$this->usersTable} WHERE id = :id LIMIT 1"
        );
        $stmt->execute(['id' => $id]);

        $row = $stmt->fetch(\PDO::FETCH_ASSOC);

        return $row === false ? null : $this->hydrate($row);
    }

    public function findByCredentials(array $credentials): ?UserInterface
    {
        $email = $credentials['login'] ?? $credentials['email'] ?? null;

        if (! is_string($email) || $email === '') {
            return null;
        }

        if ($this->hasEmailCi) {
            $stmt = $this->pdo->prepare(
                "SELECT * FROM {$this->usersTable} WHERE email_ci = :email LIMIT 1"
            );
            $stmt->execute(['email' => mb_strtolower($email)]);
        } else {
            $stmt = $this->pdo->prepare(
                "SELECT * FROM {$this->usersTable} WHERE LOWER(email) = LOWER(:email) LIMIT 1"
            );
            $stmt->execute(['email' => $email]);
        }

        $row = $stmt->fetch(\PDO::FETCH_ASSOC);

        return $row === false ? null : $this->hydrate($row);
    }

    public function findByPersistenceCode(string $code): ?UserInterface
    {
        $stmt = $this->pdo->prepare(
            "SELECT u.* FROM {$this->usersTable} u
             INNER JOIN {$this->persistencesTable} p ON p.user_id = u.id
             WHERE p.code = :code
             LIMIT 1"
        );
        $stmt->execute(['code' => $code]);

        $row = $stmt->fetch(\PDO::FETCH_ASSOC);

        return $row === false ? null : $this->hydrate($row);
    }

    public function validateCredentials(UserInterface $user, array $credentials): bool
    {
        $password = $credentials['password'] ?? null;

        if (! is_string($password) || $password === '') {
            return false;
        }

        $hash = $user->getUserPassword();

        if (! $this->hasher->check($password, $hash)) {
            return false;
        }

        // Rehash on login - tiho ažuriramo hash ako je zastareo (npr. promjena
        // Argon2 cost parametara), bez da to utiče na rezultat provjere.
        if ($this->hasher->needsRehash($hash)) {
            $stmt = $this->pdo->prepare(
                "UPDATE {$this->usersTable} SET password = :password WHERE id = :id"
            );
            $stmt->execute([
                'password' => $this->hasher->hash($password),
                'id'       => $user->getUserId(),
            ]);
        }

        return true;
    }

    public function recordLogin(UserInterface $user): bool
    {
        $stmt = $this->pdo->prepare(
            "UPDATE {$this->usersTable} SET last_login = :now WHERE id = :id"
        );

        return $stmt->execute([
            'now' => (new \DateTimeImmutable())->format('Y-m-d H:i:s.u'),
            'id'  => $user->getUserId(),
        ]);
    }

    public function create(array $attributes): UserInterface
    {
        if (! isset($attributes['email'], $attributes['password'])
            || ! is_string($attributes['email']) || ! is_string($attributes['password'])
        ) {
            throw new \InvalidArgumentException('create() zahtijeva "email" i "password".');
        }

        $columns = ['email', 'password'];
        $values  = [
            'email'    => $attributes['email'],
            'password' => $this->hasher->hash($attributes['password']),
        ];

        foreach (['first_name', 'last_name', 'display_name', 'avatar'] as $optional) {
            if (array_key_exists($optional, $attributes)) {
                $columns[]         = $optional;
                $values[$optional] = $attributes[$optional];
            }
        }

        if (array_key_exists('permissions', $attributes)) {
            $columns[]              = 'permissions';
            $values['permissions'] = json_encode($attributes['permissions'], JSON_THROW_ON_ERROR);
        }

        $placeholders = implode(', ', array_map(static fn (string $c): string => ":{$c}", $columns));
        $columnList   = implode(', ', $columns);

        $stmt = $this->pdo->prepare(
            "INSERT INTO {$this->usersTable} ({$columnList}) VALUES ({$placeholders})"
        );
        $stmt->execute($values);

        $id = (int) $this->pdo->lastInsertId();

        $user = $this->findById($id);

        if ($user === null) {
            throw new \RuntimeException('Korisnik nije pronađen nakon kreiranja - neočekivano stanje.');
        }

        $this->dispatcher->fire('sentinel.registered', [$user]);

        return $user;
    }

    public function update(UserInterface $user, array $attributes): UserInterface
    {
        $sets   = [];
        $values = ['id' => $user->getUserId()];

        foreach (['email', 'first_name', 'last_name', 'display_name', 'avatar'] as $field) {
            if (array_key_exists($field, $attributes)) {
                $sets[]         = "{$field} = :{$field}";
                $values[$field] = $attributes[$field];
            }
        }

        if (array_key_exists('password', $attributes)) {
            if (! is_string($attributes['password']) || $attributes['password'] === '') {
                throw new \InvalidArgumentException('"password" mora biti neprazan string.');
            }
            $sets[]             = 'password = :password';
            $values['password'] = $this->hasher->hash($attributes['password']);
        }

        if (array_key_exists('permissions', $attributes)) {
            $sets[]                = 'permissions = :permissions';
            $values['permissions'] = json_encode($attributes['permissions'], JSON_THROW_ON_ERROR);
        }

        if ($sets === []) {
            return $user;
        }

        $setList = implode(', ', $sets);

        $stmt = $this->pdo->prepare(
            "UPDATE {$this->usersTable} SET {$setList} WHERE id = :id"
        );
        $stmt->execute($values);

        $updated = $this->findById($user->getUserId());

        if ($updated === null) {
            throw new \RuntimeException('Korisnik nije pronađen nakon update-a - neočekivano stanje.');
        }

        $this->dispatcher->fire('sentinel.user.updated', [$updated]);

        return $updated;
    }

    /**
     * @param array<string,mixed> $row
     */
    private function hydrate(array $row): UserInterface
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

        return new GenericUser($row, $permissions);
    }
}
