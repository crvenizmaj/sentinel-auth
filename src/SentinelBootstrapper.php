<?php

declare(strict_types=1);

namespace CrveniZmaj\SentinelAuth;

use CrveniZmaj\SentinelAuth\Activations\PdoActivationRepository;
use CrveniZmaj\SentinelAuth\Checkpoints\ActivationCheckpoint;
use CrveniZmaj\SentinelAuth\Checkpoints\CheckpointInterface;
use CrveniZmaj\SentinelAuth\Checkpoints\ThrottleCheckpoint;
use CrveniZmaj\SentinelAuth\Events\DispatcherInterface;
use CrveniZmaj\SentinelAuth\Events\SimpleDispatcher;
use CrveniZmaj\SentinelAuth\Hashing\HasherInterface;
use CrveniZmaj\SentinelAuth\Hashing\NativeHasher;
use CrveniZmaj\SentinelAuth\Persistences\PdoPersistenceRepository;
use CrveniZmaj\SentinelAuth\Reminders\PdoReminderRepository;
use CrveniZmaj\SentinelAuth\Roles\PdoRoleRepository;
use CrveniZmaj\SentinelAuth\Sessions\NativeSession;
use CrveniZmaj\SentinelAuth\Sessions\SessionInterface;
use CrveniZmaj\SentinelAuth\Throttling\PdoThrottleRepositoryLog;
use CrveniZmaj\SentinelAuth\Throttling\PdoThrottleRepositoryStateful;
use CrveniZmaj\SentinelAuth\Throttling\ThrottleRepositoryInterface;
use CrveniZmaj\SentinelAuth\Users\PdoUserRepository;

/**
 * Primjer konfiguracije:
 *
 * ```php
 * $sentinel = SentinelBootstrapper::create([
 *     'pdo' => $pdo, // \PDO instanca
 *     'tables' => [
 *         'users'        => 'users',
 *         'roles'        => 'roles',
 *         'role_users'   => 'role_users',
 *         'persistences' => 'persistences',
 *         'activations'  => 'activations',
 *         'reminders'    => 'reminders',
 *         'throttle'     => 'throttle',
 *     ],
 *     'has_email_ci'     => true,        // true samo kada users ima kolonu email_ci
 *     'throttle_strategy' => 'log',       // 'log' (red po promašaju) | 'stateful' (brojači)
 *     'throttle'         => [...],        // vidi PdoThrottleRepositoryLog/Stateful config
 *     'persistences'     => ['expires_minutes' => 43200], // 30 dana, ne kraće od remember_days
 *     'activations'      => ['expires_minutes' => 1440],
 *     'reminders'        => ['expires_minutes' => 60],
 *     'checkpoints'      => ['activation'], // redoslijed izvršavanja; 'throttle' je suvišan
 *     'dispatcher'       => $myDispatcher, // opciono, default SimpleDispatcher
 *     'hasher'           => $myHasher,     // opciono, default NativeHasher (Argon2id)
 * ]);
 * ```
 *
 * Aplikacija kojoj treba i čuvanje prijave u sesiji/kolačiću zove createGuard()
 * sa istom konfiguracijom i dodatnim ključevima:
 *
 * ```php
 * $guard = SentinelBootstrapper::createGuard([
 *     // ... sve kao gore ...
 *     'session' => $mySession, // opciono, default NativeSession
 *     'guard'   => [
 *         'remember_cookie' => 'sentinel_remember',
 *         'remember_days'   => 30,
 *         'secure_cookie'   => true, // false samo za lokalni razvoj bez HTTPS-a
 *     ],
 * ]);
 *
 * $sentinel = $guard->getSentinel();
 * ```
 */
final class SentinelBootstrapper
{
    /**
     * @param array<string,mixed> $config
     */
    public static function create(array $config): Sentinel
    {
        if (! isset($config['pdo']) || ! $config['pdo'] instanceof \PDO) {
            throw new \InvalidArgumentException("Konfiguracija mora sadržavati 'pdo' (\\PDO instanca).");
        }

        /** @var \PDO $pdo */
        $pdo = $config['pdo'];

        /** @var array<string,string> $tables */
        $tables = $config['tables'] ?? [];

        $dispatcher = $config['dispatcher'] ?? new SimpleDispatcher();

        if (! $dispatcher instanceof DispatcherInterface) {
            throw new \InvalidArgumentException("'dispatcher' mora implementirati DispatcherInterface.");
        }

        $hasher = $config['hasher'] ?? new NativeHasher();

        if (! $hasher instanceof HasherInterface) {
            throw new \InvalidArgumentException("'hasher' mora implementirati HasherInterface.");
        }

        /** @var array{expires_minutes?: int} $persistenceConf */
        $persistenceConf = $config['persistences'] ?? [];

        $users = new PdoUserRepository($pdo, $hasher, $dispatcher, [
            'users_table'                 => $tables['users'] ?? 'users',
            'persistences_table'          => $tables['persistences'] ?? 'persistences',
            'has_email_ci'                => (bool) ($config['has_email_ci'] ?? false),
            'persistence_expires_minutes' => $persistenceConf['expires_minutes'] ?? 43200,
        ]);

        $roles = new PdoRoleRepository($pdo, $dispatcher, [
            'roles_table'      => $tables['roles'] ?? 'roles',
            'role_users_table' => $tables['role_users'] ?? 'role_users',
        ]);

        $persistences = new PdoPersistenceRepository($pdo, array_merge(
            ['table' => $tables['persistences'] ?? 'persistences'],
            $persistenceConf,
        ));

        $activations = new PdoActivationRepository($pdo, array_merge(
            ['table' => $tables['activations'] ?? 'activations'],
            $config['activations'] ?? [],
        ));

        $reminders = new PdoReminderRepository($pdo, array_merge(
            ['table' => $tables['reminders'] ?? 'reminders'],
            $config['reminders'] ?? [],
        ));

        $throttle = self::createThrottleRepository($pdo, $tables, $config);

        $checkpoints = self::createCheckpoints(
            // 'throttle' nije u podrazumijevanim: authenticate() istu provjeru radi prije lozinke.
            $config['checkpoints'] ?? ['activation'],
            $activations,
            $throttle,
        );

        return new Sentinel(
            $users,
            $roles,
            $persistences,
            $activations,
            $reminders,
            $throttle,
            $dispatcher,
            $checkpoints,
            $hasher,
        );
    }

    /**
     * @param array<string,mixed> $config Konfiguracija za create(), uz opcione 'session' i 'guard'.
     */
    public static function createGuard(array $config): SessionGuard
    {
        $session = $config['session'] ?? new NativeSession();

        if (! $session instanceof SessionInterface) {
            throw new \InvalidArgumentException("'session' mora implementirati SessionInterface.");
        }

        /** @var array{remember_cookie?: string, remember_days?: int, secure_cookie?: bool} $guard */
        $guard = $config['guard'] ?? [];

        return new SessionGuard(
            self::create($config),
            $session,
            $guard['remember_cookie'] ?? 'sentinel_remember',
            $guard['remember_days'] ?? 30,
            $guard['secure_cookie'] ?? true,
        );
    }

    /**
     * @param array<string,string> $tables
     * @param array<string,mixed>  $config
     */
    private static function createThrottleRepository(\PDO $pdo, array $tables, array $config): ThrottleRepositoryInterface
    {
        $strategy      = $config['throttle_strategy'] ?? 'log';
        $throttleConf  = array_merge(
            ['table' => $tables['throttle'] ?? 'throttle'],
            $config['throttle'] ?? [],
        );

        return match ($strategy) {
            'stateful' => new PdoThrottleRepositoryStateful($pdo, $throttleConf),
            'log'      => new PdoThrottleRepositoryLog($pdo, $throttleConf),
            default    => throw new \InvalidArgumentException(
                "Nepoznata 'throttle_strategy': {$strategy}. Dozvoljeno: 'log', 'stateful'."
            ),
        };
    }

    /**
     * @param list<string> $names
     *
     * @return list<CheckpointInterface>
     */
    private static function createCheckpoints(
        array $names,
        PdoActivationRepository $activations,
        ThrottleRepositoryInterface $throttle,
    ): array {
        $checkpoints = [];

        foreach ($names as $name) {
            $checkpoints[] = match ($name) {
                'activation' => new ActivationCheckpoint($activations),
                'throttle'   => new ThrottleCheckpoint($throttle),
                default      => throw new \InvalidArgumentException(
                    "Nepoznat checkpoint: {$name}. Dozvoljeno: 'activation', 'throttle'."
                ),
            };
        }

        return $checkpoints;
    }
}
