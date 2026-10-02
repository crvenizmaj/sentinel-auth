<?php

declare(strict_types=1);

namespace CrveniZmaj\SentinelAuth\Tests;

use CrveniZmaj\SentinelAuth\Sentinel;
use CrveniZmaj\SentinelAuth\SentinelBootstrapper;
use CrveniZmaj\SentinelAuth\Users\UserInterface;
use PHPUnit\Framework\TestCase;

/**
 * Osnova za testove nad pravom bazom. Svaki test dobija svježe tabele sa
 * prefiksom sa_test_, pa se testna baza može dijeliti sa drugim tabelama.
 */
abstract class DatabaseTestCase extends TestCase
{
    protected const IP       = '203.0.113.10';
    protected const OTHER_IP = '203.0.113.20';
    protected const PASSWORD = 'ispravna-lozinka';

    protected const TABLES = [
        'users'        => 'sa_test_users',
        'roles'        => 'sa_test_roles',
        'role_users'   => 'sa_test_role_users',
        'persistences' => 'sa_test_persistences',
        'activations'  => 'sa_test_activations',
        'reminders'    => 'sa_test_reminders',
        'throttle'     => 'sa_test_throttle',
    ];

    protected \PDO $pdo;

    protected function setUp(): void
    {
        $user = (string) getenv('SENTINEL_TEST_USER');

        if ($user === '') {
            self::markTestSkipped('Testna baza nije podešena - vidi phpunit.xml.dist.');
        }

        $this->pdo = new \PDO(
            (string) getenv('SENTINEL_TEST_DSN'),
            $user,
            (string) getenv('SENTINEL_TEST_PASSWORD'),
            [\PDO::ATTR_ERRMODE => \PDO::ERRMODE_EXCEPTION],
        );

        $this->dropTables();
        $this->createTables();
    }

    protected function tearDown(): void
    {
        if (isset($this->pdo)) {
            $this->dropTables();
        }
    }

    /**
     * @param array<string,mixed> $overrides
     *
     * @return array<string,mixed>
     */
    protected function config(array $overrides = []): array
    {
        return array_merge([
            'pdo'               => $this->pdo,
            'tables'            => self::TABLES,
            'throttle_strategy' => 'log',
        ], $overrides);
    }

    /**
     * @param array<string,mixed> $overrides
     */
    protected function sentinel(array $overrides = []): Sentinel
    {
        return SentinelBootstrapper::create($this->config($overrides));
    }

    protected function createUser(Sentinel $sentinel, string $email): UserInterface
    {
        return $sentinel->register([
            'email'      => $email,
            'password'   => self::PASSWORD,
            'first_name' => 'Pero',
        ], true)['user'];
    }

    /** Simulira protok vremena: pomjera sve upisane pokušaje unazad. */
    protected function ageAttempts(int $seconds): void
    {
        $this->pdo->exec(
            'UPDATE ' . self::TABLES['throttle'] . " SET created_at = created_at - INTERVAL {$seconds} SECOND"
        );
    }

    protected function countRows(string $table, string $where = '1=1'): int
    {
        return (int) $this->pdo->query('SELECT COUNT(*) FROM ' . self::TABLES[$table] . " WHERE {$where}")->fetchColumn();
    }

    private function dropTables(): void
    {
        foreach (['throttle', 'reminders', 'activations', 'persistences', 'role_users', 'roles', 'users'] as $table) {
            $this->pdo->exec('DROP TABLE IF EXISTS ' . self::TABLES[$table]);
        }
    }

    private function createTables(): void
    {
        $t      = self::TABLES;
        $suffix = 'ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci';
        $stamps = '`created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                   `updated_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP';

        $this->pdo->exec("CREATE TABLE {$t['users']} (
            `id` INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
            `email` VARCHAR(255) NOT NULL UNIQUE,
            `password` VARCHAR(255) NOT NULL,
            `permissions` TEXT NULL,
            `last_login` TIMESTAMP NULL,
            `first_name` VARCHAR(100) NULL,
            `last_name` VARCHAR(100) NULL,
            {$stamps}
        ) {$suffix}");

        $this->pdo->exec("CREATE TABLE {$t['roles']} (
            `id` INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
            `slug` VARCHAR(100) NOT NULL UNIQUE,
            `name` VARCHAR(255) NOT NULL,
            `permissions` TEXT NULL,
            {$stamps}
        ) {$suffix}");

        $this->pdo->exec("CREATE TABLE {$t['role_users']} (
            `user_id` INT UNSIGNED NOT NULL,
            `role_id` INT UNSIGNED NOT NULL,
            {$stamps},
            PRIMARY KEY (`user_id`, `role_id`)
        ) {$suffix}");

        $this->pdo->exec("CREATE TABLE {$t['persistences']} (
            `id` INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
            `user_id` INT UNSIGNED NOT NULL,
            `code` VARCHAR(255) NOT NULL UNIQUE,
            {$stamps}
        ) {$suffix}");

        foreach (['activations', 'reminders'] as $table) {
            $this->pdo->exec("CREATE TABLE {$t[$table]} (
                `id` INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
                `user_id` INT UNSIGNED NOT NULL,
                `code` VARCHAR(255) NOT NULL,
                `completed` TINYINT(1) NOT NULL DEFAULT 0,
                `completed_at` TIMESTAMP NULL,
                {$stamps}
            ) {$suffix}");
        }

        $this->pdo->exec("CREATE TABLE {$t['throttle']} (
            `id` INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
            `user_id` INT UNSIGNED NULL,
            `type` VARCHAR(50) NOT NULL,
            `ip` VARCHAR(45) NULL,
            {$stamps},
            INDEX `idx_user_id` (`user_id`),
            INDEX `idx_type` (`type`)
        ) {$suffix}");
    }
}
