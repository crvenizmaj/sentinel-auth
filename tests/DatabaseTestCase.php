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

    /**
     * Dodatne tabele pojedinog testa. Brišu se prije zajedničkih, jer mogu
     * imati strani ključ na users.
     *
     * @var list<string>
     */
    protected const EXTRA_TABLES = [];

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

        $this->recreateTables(dirname(__DIR__) . '/database/schema.sql');
    }

    /**
     * Briše testne tabele i pravi ih iz datih SQL datoteka, redom.
     */
    protected function recreateTables(string ...$sqlFiles): void
    {
        $this->dropTables();

        foreach ($sqlFiles as $file) {
            $this->loadSql($file);
        }
    }

    /**
     * Izvršava SQL datoteku nad testnim tabelama: nazivi tabela (`users`, ...)
     * dobijaju prefiks sa_test_, a linije komentara se preskaču.
     */
    protected function loadSql(string $file): void
    {
        $sql = (string) file_get_contents($file);

        $sql = implode("\n", array_filter(
            explode("\n", $sql),
            static fn (string $line): bool => ! str_starts_with(ltrim($line), '--'),
        ));

        foreach (self::TABLES as $name => $prefixed) {
            $sql = str_replace("`{$name}`", "`{$prefixed}`", $sql);
        }

        foreach (preg_split('/;\s*(?:\n|$)/', $sql) ?: [] as $statement) {
            if (trim($statement) !== '') {
                $this->pdo->exec($statement);
            }
        }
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
        foreach (static::EXTRA_TABLES as $table) {
            $this->pdo->exec('DROP TABLE IF EXISTS ' . $table);
        }

        foreach (['throttle', 'reminders', 'activations', 'persistences', 'role_users', 'roles', 'users'] as $table) {
            $this->pdo->exec('DROP TABLE IF EXISTS ' . self::TABLES[$table]);
        }
    }
}
