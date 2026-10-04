<?php

declare(strict_types=1);

namespace CrveniZmaj\SentinelAuth\Tests;

use CrveniZmaj\SentinelAuth\Exceptions\AuthenticationException;
use CrveniZmaj\SentinelAuth\Exceptions\ThrottlingException;
use CrveniZmaj\SentinelAuth\Sentinel;

/**
 * database/schema.sql (nova instalacija) i database/upgrade-from-cartalyst.sql.
 * Ostali testovi već rade nad schema.sql sa strategijom 'log'.
 */
final class SchemaTest extends DatabaseTestCase
{
    private const EMAIL = 'pero@example.com';

    public function testInstalacionaSemaRadiIStatefulStrategijom(): void
    {
        $sentinel = $this->sentinel(['throttle_strategy' => 'stateful']);
        $this->createUser($sentinel, self::EMAIL);

        $this->assertThrottledAfterFiveFailures($sentinel);
    }

    public function testNadogradnjaZadrzavaCartalystKolone(): void
    {
        $this->recreateTables($this->cartalystFixture());
        $before = $this->columns();

        $this->loadSql($this->upgradeScript());
        $after = $this->columns();

        // Cartalyst aplikacije nad istom bazom: nijedna kolona nije uklonjena
        // niti joj je promijenjen tip ili dozvola NULL vrijednosti.
        foreach ($before as $column => $definition) {
            self::assertSame($definition, $after[$column] ?? null, $column);
        }

        self::assertSame(
            ['attempts', 'suspended', 'banned', 'last_attempt_at', 'suspended_at'],
            array_values(array_map(
                static fn (string $column): string => substr($column, strlen(self::TABLES['throttle']) + 1),
                array_keys(array_diff_key($after, $before)),
            )),
        );
    }

    public function testBibliotekaRadiNadNadogradjenomCartalystBazom(): void
    {
        $this->recreateTables($this->cartalystFixture(), $this->upgradeScript());
        $t = self::TABLES;

        // Podaci kakve ostavlja Cartalyst: bcrypt lozinka, JSON permisije,
        // završena aktivacija sa 32-znakovnim kodom i redovi throttle loga.
        $this->pdo->exec("INSERT INTO {$t['users']} (id, email, password, permissions, created_at, updated_at)
            VALUES (1, 'pero@example.com', '" . password_hash(self::PASSWORD, PASSWORD_BCRYPT) . "', '{\"news.edit\":true}', NOW(), NOW())");
        $this->pdo->exec("INSERT INTO {$t['roles']} (id, slug, name, permissions, created_at, updated_at)
            VALUES (1, 'urednik', 'Urednik', '{\"articles.*\":true}', NOW(), NOW())");
        $this->pdo->exec("INSERT INTO {$t['role_users']} (user_id, role_id, created_at, updated_at) VALUES (1, 1, NOW(), NOW())");
        $this->pdo->exec("INSERT INTO {$t['activations']} (user_id, code, completed, completed_at, created_at, updated_at)
            VALUES (1, '" . str_repeat('A', 32) . "', 1, NOW(), NOW(), NOW())");
        $this->pdo->exec("INSERT INTO {$t['throttle']} (user_id, type, ip, created_at, updated_at) VALUES
            (NULL, 'global', NULL, NOW(), NOW()), (NULL, 'ip', '" . self::IP . "', NOW(), NOW()), (1, 'user', NULL, NOW(), NOW())");

        $sentinel = $this->sentinel(['throttle_strategy' => 'stateful', 'checkpoints' => ['activation']]);

        $user = $sentinel->authenticate(['email' => self::EMAIL, 'password' => self::PASSWORD], self::IP)['user'];

        self::assertStringStartsWith('$argon2id$', $this->password(), 'bcrypt hash je prepisan u Argon2id');
        self::assertTrue(password_verify(self::PASSWORD, $this->password()), 'Cartalyst ga i dalje provjerava');
        self::assertTrue($sentinel->can($user, 'news.edit'));
        self::assertTrue($sentinel->can($user, 'articles.publish'));

        $code = $sentinel->requestPasswordReset($user);
        self::assertTrue($sentinel->resetPassword($user->getUserId(), $code, 'nova-lozinka'));

        $registered = $sentinel->register(['email' => 'mara@example.com', 'password' => 'lozinka-mare'])['user'];
        self::assertNotNull($registered->get('created_at'), 'created_at postavlja baza');

        $this->assertThrottledAfterFiveFailures($sentinel, 'nova-lozinka');

        // I strategija 'log' radi nad istom tabelom.
        $log = $this->sentinel(['throttle_strategy' => 'log']);
        $this->attempt($log, 'mara@example.com', 'pogresna');
        self::assertSame(1, $this->countRows('throttle', "type = 'login_failed'"));
    }

    private function assertThrottledAfterFiveFailures(Sentinel $sentinel, string $password = self::PASSWORD): void
    {
        for ($i = 0; $i < 5; $i++) {
            self::assertSame(AuthenticationException::class, $this->attempt($sentinel, self::EMAIL, 'pogresna')::class);
        }

        self::assertSame(ThrottlingException::class, $this->attempt($sentinel, self::EMAIL, $password)::class);
    }

    private function attempt(Sentinel $sentinel, string $email, string $password): AuthenticationException
    {
        try {
            $sentinel->authenticate(['email' => $email, 'password' => $password], self::IP);
        } catch (AuthenticationException $e) {
            return $e;
        }

        self::fail('prijava je morala biti odbijena');
    }

    private function password(): string
    {
        return (string) $this->pdo->query('SELECT password FROM ' . self::TABLES['users'] . ' WHERE id = 1')->fetchColumn();
    }

    /**
     * @return array<string,string> "tabela.kolona" => "tip|NULL"
     */
    private function columns(): array
    {
        $stmt = $this->pdo->query(
            "SELECT TABLE_NAME, COLUMN_NAME, COLUMN_TYPE, IS_NULLABLE FROM information_schema.COLUMNS
             WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME IN ('" . implode("','", self::TABLES) . "')
             ORDER BY TABLE_NAME, ORDINAL_POSITION"
        );

        $columns = [];

        foreach ($stmt->fetchAll(\PDO::FETCH_ASSOC) as $row) {
            $columns["{$row['TABLE_NAME']}.{$row['COLUMN_NAME']}"] = "{$row['COLUMN_TYPE']}|{$row['IS_NULLABLE']}";
        }

        return $columns;
    }

    private function cartalystFixture(): string
    {
        return __DIR__ . '/fixtures/cartalyst-sentinel-2.sql';
    }

    private function upgradeScript(): string
    {
        return dirname(__DIR__) . '/database/upgrade-from-cartalyst.sql';
    }
}
