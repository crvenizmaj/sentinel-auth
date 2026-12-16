<?php

declare(strict_types=1);

namespace CrveniZmaj\SentinelAuth;

use CrveniZmaj\SentinelAuth\Activations\ActivationRepositoryInterface;
use CrveniZmaj\SentinelAuth\Checkpoints\CheckpointInterface;
use CrveniZmaj\SentinelAuth\Events\DispatcherInterface;
use CrveniZmaj\SentinelAuth\Exceptions\AuthenticationException;
use CrveniZmaj\SentinelAuth\Exceptions\ThrottlingException;
use CrveniZmaj\SentinelAuth\Hashing\HasherInterface;
use CrveniZmaj\SentinelAuth\Persistences\PersistenceRepositoryInterface;
use CrveniZmaj\SentinelAuth\Reminders\ReminderRepositoryInterface;
use CrveniZmaj\SentinelAuth\Roles\RoleRepositoryInterface;
use CrveniZmaj\SentinelAuth\Throttling\ThrottleRepositoryInterface;
use CrveniZmaj\SentinelAuth\Users\UserInterface;
use CrveniZmaj\SentinelAuth\Users\UserRepositoryInterface;

/**
 * @phpstan-type AuthResult array{user: UserInterface, persistence_code: string}
 */
final class Sentinel
{
    use PermissionsTrait;

    /**
     * @param list<CheckpointInterface> $checkpoints Izvršavaju se nakon uspješne
     *        provjere lozinke, redoslijedom kako su navedeni (npr. activation prije throttle).
     * @param ?HasherInterface $hasher Isti hasher kao u repozitoriju korisnika; koristi se
     *        samo da prijava nepostojećeg korisnika traje kao i prijava postojećeg.
     */
    public function __construct(
        private readonly UserRepositoryInterface $users,
        private readonly RoleRepositoryInterface $roles,
        private readonly PersistenceRepositoryInterface $persistences,
        private readonly ActivationRepositoryInterface $activations,
        private readonly ReminderRepositoryInterface $reminders,
        private readonly ThrottleRepositoryInterface $throttle,
        private readonly DispatcherInterface $dispatcher,
        private readonly array $checkpoints = [],
        private readonly ?HasherInterface $hasher = null,
    ) {
    }

    /**
     * @param array{login?: string, email?: string, password: string} $credentials
     * @param bool $remember Ne utiče na izdavanje persistence koda - kod se izdaje
     *                       pri svakoj prijavi. O tome da li se kod čuva i u
     *                       kolačiću odlučuje pozivalac (vidi SessionGuard).
     *
     * @return AuthResult
     *
     * @throws AuthenticationException Pogrešni podaci, throttling, ili neaktiviran nalog.
     */
    public function authenticate(#[\SensitiveParameter] array $credentials, string $ip, bool $remember = false): array
    {
        // Pre-check za NEIDENTIFIKOVANE pokušaje (npr. distribuirani napad sa
        // mnogo nepostojećih email-ova) - global i IP nivo, user nivo nemoguć
        // jer korisnik još nije pronađen.
        $preStatus = $this->throttle->check(null, $ip);

        if (! $preStatus->allowed) {
            throw new ThrottlingException($preStatus->retryAfterSeconds, $preStatus->reason ?? 'Throttled.');
        }

        $user = $this->users->findByCredentials($credentials);

        if ($user === null) {
            $this->spendHashTime($credentials);

            $this->throttle->log(null, $ip, false);

            throw new AuthenticationException('Neispravni podaci za prijavu.');
        }

        // Blokiran korisnik dobija poruku o blokadi i sa pogrešnom lozinkom,
        // a pokušaj tokom blokade se ne upisuje.
        $userStatus = $this->throttle->check($user->getUserId(), $ip);

        if (! $userStatus->allowed) {
            throw new ThrottlingException($userStatus->retryAfterSeconds, $userStatus->reason ?? 'Throttled.');
        }

        if (! $this->users->validateCredentials($user, $credentials)) {
            $this->throttle->log($user->getUserId(), $ip, false);

            throw new AuthenticationException('Neispravni podaci za prijavu.');
        }

        // Lozinka je ispravna - dodatne provjere (aktivacija, MFA u budućnosti...).
        foreach ($this->checkpoints as $checkpoint) {
            $checkpoint->check($user, $ip);
        }

        $this->throttle->log($user->getUserId(), $ip, true);

        $this->users->recordLogin($user);

        $this->dispatcher->fire('sentinel.login', [$user]);

        // Kod se izdaje pri svakoj prijavi - njime se sesija veže za red u
        // tabeli persistences, pa se može opozvati sa servera.
        $persistenceCode = $this->persistences->persist($user->getUserId());

        return ['user' => $user, 'persistence_code' => $persistenceCode];
    }

    /**
     * Vraća korisnika na osnovu persistence koda, ili null ako kod nije važeći.
     */
    public function check(#[\SensitiveParameter] string $persistenceCode): ?UserInterface
    {
        return $this->users->findByPersistenceCode($persistenceCode);
    }

    /**
     * @param bool $everywhere Ako je true, briše SVE persistence kodove korisnika
     *                          (logout sa svih uređaja), ignorišući $persistenceCode.
     */
    public function logout(UserInterface $user, #[\SensitiveParameter] ?string $persistenceCode = null, bool $everywhere = false): void
    {
        if ($everywhere) {
            $this->persistences->flush($user->getUserId());
        } elseif ($persistenceCode !== null) {
            $this->persistences->forget($persistenceCode);
        }

        $this->dispatcher->fire('sentinel.logout', [$user]);
    }

    /**
     * @param array<string,mixed> $attributes Mora sadržavati 'email' i 'password'.
     * @param bool $activate Ako je true, nalog se odmah označava kao aktiviran
     *                        (npr. OAuth registracija gdje je email već verifikovan kod providera).
     *
     * @return array{user: UserInterface, activation_code: ?string}
     */
    public function register(#[\SensitiveParameter] array $attributes, bool $activate = false): array
    {
        $user = $this->users->create($attributes);

        if ($activate) {
            // Kreiramo i odmah kompletiramo - ostavlja audit trag u activations tabeli.
            $code = $this->activations->create($user->getUserId());
            $this->activations->complete($user->getUserId(), $code);

            $this->dispatcher->fire('sentinel.activated', [$user]);

            return ['user' => $user, 'activation_code' => null];
        }

        $code = $this->activations->create($user->getUserId());

        $this->dispatcher->fire('sentinel.activation.created', [$user, $code]);

        return ['user' => $user, 'activation_code' => $code];
    }

    public function activate(int $userId, #[\SensitiveParameter] string $code): bool
    {
        $completed = $this->activations->complete($userId, $code);
        $user      = $completed ? $this->users->findById($userId) : null;

        // Isti payload kao kod register(..., true): [UserInterface].
        if ($user !== null) {
            $this->dispatcher->fire('sentinel.activated', [$user]);
        }

        return $completed;
    }

    /**
     * Pokreće zahtjev za reset lozinke. Vraća kod koji aplikacija šalje
     * korisniku (npr. u email linku).
     */
    public function requestPasswordReset(UserInterface $user): string
    {
        $code = $this->reminders->create($user->getUserId());

        $this->dispatcher->fire('sentinel.reminder.created', [$user, $code]);

        return $code;
    }

    /**
     * Kompletira reset lozinke. Pri uspjehu, briše SVE persistence kodove
     * korisnika (logout everywhere) - standardna sigurnosna mjera, jer
     * promjena lozinke obično znači "neko drugi je možda imao pristup".
     *
     * @throws \InvalidArgumentException Nevažeća nova lozinka; kod tada ostaje
     *                                   važeći, pa korisnik može pokušati ponovo.
     */
    public function resetPassword(int $userId, #[\SensitiveParameter] string $code, #[\SensitiveParameter] string $newPassword): bool
    {
        if (! $this->reminders->exists($userId, $code)) {
            return false;
        }

        $user = $this->users->findById($userId);

        if ($user === null) {
            return false;
        }

        // Kod se troši tek nakon što je lozinka promijenjena: ako update()
        // odbije lozinku, kod ostaje važeći.
        $this->users->update($user, ['password' => $newPassword]);

        $this->reminders->complete($userId, $code);

        $this->persistences->flush($userId);

        $this->dispatcher->fire('sentinel.password.reset', [$user]);

        return true;
    }

    /**
     * Provjerava da li korisnik ima datu permisiju, spajajući direktne
     * user permisije sa permisijama svih dodijeljenih rola (vidi PermissionsTrait).
     */
    public function can(UserInterface $user, string $permission): bool
    {
        $roles = $this->roles->getRolesForUser($user->getUserId());

        $rolePermissionSets = array_map(
            static fn ($role): array => $role->getPermissions(),
            $roles,
        );

        $merged = $this->mergePermissions($user->getPermissions(), $rolePermissionSets);

        return $this->permissionAllows($merged, $permission);
    }

    public function inRole(UserInterface $user, string $roleSlug): bool
    {
        foreach ($this->roles->getRolesForUser($user->getUserId()) as $role) {
            if ($role->getRoleSlug() === $roleSlug) {
                return true;
            }
        }

        return false;
    }

    /**
     * Za nepostojećeg korisnika troši približno isto vrijeme kao provjera
     * lozinke, da se iz vremena odgovora ne može zaključiti da li nalog
     * postoji. Granice ulaza su iste kao u PdoUserRepository::validateCredentials().
     *
     * @param array<string,mixed> $credentials
     */
    private function spendHashTime(#[\SensitiveParameter] array $credentials): void
    {
        $password = $credentials['password'] ?? null;

        if ($this->hasher === null || ! is_string($password) || $password === '' || strlen($password) > 4096) {
            return;
        }

        $this->hasher->hash($password);
    }

    public function getUserRepository(): UserRepositoryInterface
    {
        return $this->users;
    }

    public function getRoleRepository(): RoleRepositoryInterface
    {
        return $this->roles;
    }
}
