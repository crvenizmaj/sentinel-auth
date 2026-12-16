<?php

declare(strict_types=1);

namespace CrveniZmaj\SentinelAuth\Users;

use CrveniZmaj\SentinelAuth\Events\DispatcherInterface;
use CrveniZmaj\SentinelAuth\Exceptions\UserExistsException;
use CrveniZmaj\SentinelAuth\Hashing\HasherInterface;
use CrveniZmaj\SentinelAuth\Persistences\PdoPersistenceRepository;
use CrveniZmaj\SentinelAuth\ValidatesCode;
use CrveniZmaj\SentinelAuth\ValidatesIdentifier;

/**
 * PDO implementacija nad `users` tabelom.
 *
 * Razlike između šema različitih baza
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
    use ValidatesCode;
    use ValidatesIdentifier;

    private readonly string $usersTable;
    private readonly string $persistencesTable;

    /** Da li `users` tabela ima generisanu `email_ci` kolonu. */
    private readonly bool $hasEmailCi;

    /** Koliko minuta od izdavanja je persistence kod važeći (isto kao u PdoPersistenceRepository). */
    private readonly int $persistenceExpiresMinutes;

    /** Maksimalna dužina email-a koju prihvatamo na ulazu (RFC 5321 limit je 254). */
    private const MAX_EMAIL_LENGTH = 254;

    /**
     * @param array{
     *     users_table?: string,
     *     persistences_table?: string,
     *     has_email_ci?: bool,
     *     persistence_expires_minutes?: int,
     * } $config
     */
    public function __construct(
        private readonly \PDO $pdo,
        private readonly HasherInterface $hasher,
        private readonly DispatcherInterface $dispatcher,
        array $config = [],
    ) {
        $this->usersTable        = $this->validateIdentifier($config['users_table'] ?? 'users', 'users table');
        $this->persistencesTable = $this->validateIdentifier($config['persistences_table'] ?? 'persistences', 'persistences table');
        $this->hasEmailCi        = $config['has_email_ci'] ?? false;

        $persistenceExpiresMinutes = $config['persistence_expires_minutes'] ?? 43200; // 30 dana default

        if ($persistenceExpiresMinutes <= 0) {
            throw new \InvalidArgumentException('persistence_expires_minutes mora biti pozitivan broj.');
        }

        $this->persistenceExpiresMinutes = $persistenceExpiresMinutes;
    }

    public function findById(int $id): ?UserInterface
    {
        if ($id <= 0) {
            return null;
        }

        $stmt = $this->pdo->prepare(
            "SELECT * FROM {$this->usersTable} WHERE id = :id LIMIT 1"
        );
        $stmt->bindValue(':id', $id, \PDO::PARAM_INT);
        $stmt->execute();

        $row = $stmt->fetch(\PDO::FETCH_ASSOC);

        return $row === false ? null : $this->hydrate($row);
    }

    public function findByCredentials(#[\SensitiveParameter] array $credentials): ?UserInterface
    {
        $email = $credentials['login'] ?? $credentials['email'] ?? null;

        if (! is_string($email) || ! $this->isValidEmailForLookup($email)) {
            return null;
        }

        if ($this->hasEmailCi) {
            $stmt = $this->pdo->prepare(
                "SELECT * FROM {$this->usersTable} WHERE email_ci = :email LIMIT 1"
            );
            $stmt->bindValue(':email', mb_strtolower($email), \PDO::PARAM_STR);
        } else {
            $stmt = $this->pdo->prepare(
                "SELECT * FROM {$this->usersTable} WHERE LOWER(email) = LOWER(:email) LIMIT 1"
            );
            $stmt->bindValue(':email', $email, \PDO::PARAM_STR);
        }

        $stmt->execute();

        $row = $stmt->fetch(\PDO::FETCH_ASSOC);

        return $row === false ? null : $this->hydrate($row);
    }

    public function findByPersistenceCode(#[\SensitiveParameter] string $code): ?UserInterface
    {
        if (! $this->isValidCode($code)) {
            return null;
        }

        $stmt = $this->pdo->prepare(
            "SELECT u.* FROM {$this->usersTable} u
             INNER JOIN {$this->persistencesTable} p ON p.user_id = u.id
             WHERE p.code IN (:hashed, :plain)
               AND p.created_at > NOW(6) - INTERVAL {$this->persistenceExpiresMinutes} MINUTE
             LIMIT 1"
        );
        // Hashiran kod, ili kod u čistom obliku iz verzija do 1.2.x (vidi PdoPersistenceRepository).
        $stmt->bindValue(':hashed', PdoPersistenceRepository::hashCode($code), \PDO::PARAM_STR);
        $stmt->bindValue(':plain', $code, \PDO::PARAM_STR);
        $stmt->execute();

        $row = $stmt->fetch(\PDO::FETCH_ASSOC);

        return $row === false ? null : $this->hydrate($row);
    }

    public function validateCredentials(UserInterface $user, #[\SensitiveParameter] array $credentials): bool
    {
        $password = $credentials['password'] ?? null;

        if (! is_string($password) || $password === '') {
            return false;
        }

        // Gornja granica dužine - password_verify() je relativno spor
        // (po dizajnu), pa izuzetno dugačak unos (npr. nekoliko MB stringa
        // poslat namjerno) može biti jeftin DoS vektor. 4096 karaktera je
        // daleko iznad bilo koje realne lozinke.
        if (strlen($password) > 4096) {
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
            $stmt->bindValue(':password', $this->hasher->hash($password), \PDO::PARAM_STR);
            $stmt->bindValue(':id', $user->getUserId(), \PDO::PARAM_INT);
            $stmt->execute();
        }

        return true;
    }

    public function recordLogin(UserInterface $user): bool
    {
        $stmt = $this->pdo->prepare(
            "UPDATE {$this->usersTable} SET last_login = NOW(6) WHERE id = :id"
        );
        $stmt->bindValue(':id', $user->getUserId(), \PDO::PARAM_INT);

        return $stmt->execute();
    }

    public function create(#[\SensitiveParameter] array $attributes): UserInterface
    {
        if (! isset($attributes['email'], $attributes['password'])
            || ! is_string($attributes['email']) || ! is_string($attributes['password'])
        ) {
            throw new \InvalidArgumentException('create() zahtijeva "email" i "password".');
        }

        if (! $this->isValidEmailForWrite($attributes['email'])) {
            throw new \InvalidArgumentException('"email" nije validna email adresa.');
        }

        if ($attributes['password'] === '' || strlen($attributes['password']) > 4096) {
            throw new \InvalidArgumentException('"password" mora biti neprazan i ne duži od 4096 karaktera.');
        }

        $columns = ['email', 'password'];
        $values  = [
            'email'    => $attributes['email'],
            'password' => $this->hasher->hash($attributes['password']),
        ];
        $types = [
            'email'    => \PDO::PARAM_STR,
            'password' => \PDO::PARAM_STR,
        ];

        foreach (['first_name', 'last_name', 'display_name', 'avatar'] as $optional) {
            if (array_key_exists($optional, $attributes)) {
                if ($attributes[$optional] !== null && ! is_string($attributes[$optional])) {
                    throw new \InvalidArgumentException("\"{$optional}\" mora biti string ili null.");
                }
                $columns[]         = $optional;
                $values[$optional] = $attributes[$optional];
                $types[$optional]  = $attributes[$optional] === null ? \PDO::PARAM_NULL : \PDO::PARAM_STR;
            }
        }

        if (array_key_exists('permissions', $attributes)) {
            if (! is_array($attributes['permissions'])) {
                throw new \InvalidArgumentException('"permissions" mora biti array<string,bool>.');
            }
            $columns[]              = 'permissions';
            $values['permissions']  = json_encode($attributes['permissions'], JSON_THROW_ON_ERROR);
            $types['permissions']   = \PDO::PARAM_STR;
        }

        $placeholders = implode(', ', array_map(static fn (string $c): string => ":{$c}", $columns));
        $columnList   = implode(', ', $columns);

        $stmt = $this->pdo->prepare(
            "INSERT INTO {$this->usersTable} ({$columnList}) VALUES ({$placeholders})"
        );

        foreach ($values as $key => $value) {
            $stmt->bindValue(":{$key}", $value, $types[$key]);
        }

        $this->executeWrite($stmt);

        $id = (int) $this->pdo->lastInsertId();

        $user = $this->findById($id);

        if ($user === null) {
            throw new \RuntimeException('Korisnik nije pronađen nakon kreiranja - neočekivano stanje.');
        }

        $this->dispatcher->fire('sentinel.registered', [$user]);

        return $user;
    }

    public function update(UserInterface $user, #[\SensitiveParameter] array $attributes): UserInterface
    {
        $sets   = [];
        $types  = ['id' => \PDO::PARAM_INT];
        $values = ['id' => $user->getUserId()];

        foreach (['email', 'first_name', 'last_name', 'display_name', 'avatar'] as $field) {
            if (array_key_exists($field, $attributes)) {
                if ($field === 'email') {
                    if (! is_string($attributes['email']) || ! $this->isValidEmailForWrite($attributes['email'])) {
                        throw new \InvalidArgumentException('"email" nije validna email adresa.');
                    }
                } elseif ($attributes[$field] !== null && ! is_string($attributes[$field])) {
                    throw new \InvalidArgumentException("\"{$field}\" mora biti string ili null.");
                }

                $sets[]         = "{$field} = :{$field}";
                $values[$field] = $attributes[$field];
                $types[$field]  = $attributes[$field] === null ? \PDO::PARAM_NULL : \PDO::PARAM_STR;
            }
        }

        if (array_key_exists('password', $attributes)) {
            if (! is_string($attributes['password']) || $attributes['password'] === '' || strlen($attributes['password']) > 4096) {
                throw new \InvalidArgumentException('"password" mora biti neprazan string, ne duži od 4096 karaktera.');
            }
            $sets[]             = 'password = :password';
            $values['password'] = $this->hasher->hash($attributes['password']);
            $types['password']  = \PDO::PARAM_STR;
        }

        if (array_key_exists('permissions', $attributes)) {
            if (! is_array($attributes['permissions'])) {
                throw new \InvalidArgumentException('"permissions" mora biti array<string,bool>.');
            }
            $sets[]                = 'permissions = :permissions';
            $values['permissions'] = json_encode($attributes['permissions'], JSON_THROW_ON_ERROR);
            $types['permissions']  = \PDO::PARAM_STR;
        }

        if ($sets === []) {
            return $user;
        }

        $setList = implode(', ', $sets);

        $stmt = $this->pdo->prepare(
            "UPDATE {$this->usersTable} SET {$setList} WHERE id = :id"
        );

        foreach ($values as $key => $value) {
            $stmt->bindValue(":{$key}", $value, $types[$key]);
        }

        $this->executeWrite($stmt);

        $updated = $this->findById($user->getUserId());

        if ($updated === null) {
            throw new \RuntimeException('Korisnik nije pronađen nakon update-a - neočekivano stanje.');
        }

        $this->dispatcher->fire('sentinel.user.updated', [$updated]);

        return $updated;
    }

    /**
     * Izvršava INSERT/UPDATE nad users tabelom; zauzet email (MySQL greška
     * 1062 na ključu sa "email" u nazivu, uključujući email_ci) postaje
     * UserExistsException, a ostale greške baze prolaze nepromijenjene.
     */
    private function executeWrite(\PDOStatement $stmt): void
    {
        try {
            $stmt->execute();
        } catch (\PDOException $e) {
            if ((int) ($e->errorInfo[1] ?? 0) === 1062 && str_contains($e->getMessage(), 'email')) {
                throw new UserExistsException();
            }

            throw $e;
        }
    }

    /**
     * Provjera za WHERE lookup (login) - blaža, samo dužina i da nema
     * kontrolnih karaktera. Ne odbijamo agresivno na lookup-u jer false
     * negative (odbiti validan email) je ovdje gora greška od false positive.
     */
    private function isValidEmailForLookup(string $email): bool
    {
        if ($email === '' || strlen($email) > self::MAX_EMAIL_LENGTH) {
            return false;
        }

        // Odbija null-byte i kontrolne karaktere - ne radi se o filteru
        // SQL injection-a (parametri su bind-ovani), nego o sprečavanju
        // čudnih edge-case-ova u downstream logovanju/email slanju.
        return preg_match('/[\x00-\x1F\x7F]/', $email) !== 1;
    }

    /**
     * Provjera za UPSERT (create/update) - striktnija, koristi PHP-ov
     * ugrađeni FILTER_VALIDATE_EMAIL. Ovo je "fail fast" provjera ulaznih
     * podataka, ne sigurnosna mjera u smislu SQL injection-a.
     */
    private function isValidEmailForWrite(string $email): bool
    {
        if ($email === '' || strlen($email) > self::MAX_EMAIL_LENGTH) {
            return false;
        }

        return filter_var($email, FILTER_VALIDATE_EMAIL) !== false;
    }

    /**
     * @param array<string,mixed> $row
     */
    private function hydrate(array $row): UserInterface
    {
        if (! isset($row['id'], $row['email'], $row['password'])) {
            throw new \UnexpectedValueException('Red iz users tabele nema očekivane kolone (id/email/password).');
        }

        $permissionsRaw = $row['permissions'] ?? null;

        $permissions = [];

        if (is_string($permissionsRaw) && $permissionsRaw !== '') {
            try {
                /** @var mixed $decoded */
                $decoded = json_decode($permissionsRaw, true, flags: JSON_THROW_ON_ERROR);
            } catch (\JsonException) {
                // Korumpiran JSON u koloni ne smije srušiti login flow -
                // tretiramo kao "nema direktnih user permisija", role
                // permisije se i dalje primjenjuju normalno.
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

        return new GenericUser($row, $permissions);
    }
}
