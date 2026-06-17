<?php

declare(strict_types=1);

namespace VasaOrg\SentinelAuth;

use VasaOrg\SentinelAuth\Activations\PdoActivationRepository;
use VasaOrg\SentinelAuth\Checkpoints\ActivationCheckpoint;
use VasaOrg\SentinelAuth\Checkpoints\CheckpointInterface;
use VasaOrg\SentinelAuth\Checkpoints\ThrottleCheckpoint;
use VasaOrg\SentinelAuth\Events\DispatcherInterface;
use VasaOrg\SentinelAuth\Events\SimpleDispatcher;
use VasaOrg\SentinelAuth\Hashing\HasherInterface;
use VasaOrg\SentinelAuth\Hashing\NativeHasher;
use VasaOrg\SentinelAuth\Persistences\PdoPersistenceRepository;
use VasaOrg\SentinelAuth\Reminders\PdoReminderRepository;
use VasaOrg\SentinelAuth\Roles\PdoRoleRepository;
use VasaOrg\SentinelAuth\Throttling\PdoThrottleRepositoryLog;
use VasaOrg\SentinelAuth\Throttling\PdoThrottleRepositoryStateful;
use VasaOrg\SentinelAuth\Throttling\ThrottleRepositoryInterface;
use VasaOrg\SentinelAuth\Users\PdoUserRepository;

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
 *     'has_email_ci'     => true,        // auth_public: true, nnadmin: false
 *     'throttle_strategy' => 'log',       // 'log' (auth_public) | 'stateful' (nnadmin)
 *     'throttle'         => [...],        // vidi PdoThrottleRepositoryLog/Stateful config
 *     'activations'      => ['expires_minutes' => 1440],
 *     'reminders'        => ['expires_minutes' => 60],
 *     'checkpoints'      => ['activation', 'throttle'], // redoslijed izvršavanja
 *     'dispatcher'       => $myDispatcher, // opciono, default SimpleDispatcher
 *     'hasher'           => $myHasher,     // opciono, default NativeHasher (Argon2id)
 * ]);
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

        $users = new PdoUserRepository($pdo, $hasher, $dispatcher, [
            'users_table'        => $tables['users'] ?? 'users',
            'persistences_table' => $tables['persistences'] ?? 'persistences',
            'has_email_ci'       => (bool) ($config['has_email_ci'] ?? false),
        ]);

        $roles = new PdoRoleRepository($pdo, $dispatcher, [
            'roles_table'      => $tables['roles'] ?? 'roles',
            'role_users_table' => $tables['role_users'] ?? 'role_users',
        ]);

        $persistences = new PdoPersistenceRepository($pdo, [
            'table' => $tables['persistences'] ?? 'persistences',
        ]);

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
            $config['checkpoints'] ?? ['activation', 'throttle'],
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
