<?php

declare(strict_types=1);

namespace CrveniZmaj\SentinelAuth\Tests;

use CrveniZmaj\SentinelAuth\Persistences\PdoPersistenceRepository;
use CrveniZmaj\SentinelAuth\Users\UserInterface;

/**
 * Persistence kodovi se u bazi čuvaju kao 'sha256:' + SHA-256 koda, pa
 * curenje baze ne daje upotrebljive prijave. Kodovi u čistom obliku iz
 * ranijih verzija važe do isteka roka.
 */
final class PersistenceHashTest extends DatabaseTestCase
{
    private const EMAIL = 'pero@example.com';

    public function testKodSeUBaziCuvaKaoHash(): void
    {
        $sentinel = $this->sentinel();
        $user     = $this->createUser($sentinel, self::EMAIL);

        $code = $this->login();

        self::assertSame(['sha256:' . hash('sha256', $code)], $this->storedCodes());
        self::assertSame($user->getUserId(), $sentinel->check($code)?->getUserId());
    }

    public function testVrijednostIzBazeNijeUpotrebljivaKaoKod(): void
    {
        $sentinel = $this->sentinel();
        $this->createUser($sentinel, self::EMAIL);
        $this->login();

        $stored = $this->storedCodes()[0];
        $hex    = substr($stored, strlen('sha256:'));

        $persistences = $this->persistences();

        foreach ([$stored, $hex] as $leaked) {
            self::assertNull($sentinel->check($leaked));
            self::assertNull($persistences->check($leaked));
        }
    }

    public function testOdjavaBriseHashiranKod(): void
    {
        $sentinel = $this->sentinel();
        $user     = $this->createUser($sentinel, self::EMAIL);
        $code     = $this->login();

        $sentinel->logout($user, $code);

        self::assertSame([], $this->storedCodes());
    }

    public function testKodUCistomOblikuIzRanijeVerzijeVaziDoIsteka(): void
    {
        $sentinel = $this->sentinel(['persistences' => ['expires_minutes' => 60]]);
        $user     = $this->createUser($sentinel, self::EMAIL);
        $plain    = $this->insertPlainCode($user);

        self::assertSame($user->getUserId(), $sentinel->check($plain)?->getUserId());
        self::assertSame($user->getUserId(), $this->persistences()->check($plain));

        $this->pdo->exec('UPDATE ' . self::TABLES['persistences'] . ' SET created_at = created_at - INTERVAL 61 MINUTE');

        self::assertNull($sentinel->check($plain), 'stari kod ističe kao i novi');
    }

    public function testOdjavaBriseKodUCistomObliku(): void
    {
        $sentinel = $this->sentinel();
        $user     = $this->createUser($sentinel, self::EMAIL);
        $plain    = $this->insertPlainCode($user);

        $sentinel->logout($user, $plain);

        self::assertSame([], $this->storedCodes());
    }

    private function login(): string
    {
        return $this->sentinel()->authenticate(
            ['email' => self::EMAIL, 'password' => self::PASSWORD],
            self::IP,
        )['persistence_code'];
    }

    /** Red kakav je upisivala verzija 1.2.x (kod u čistom obliku). */
    private function insertPlainCode(UserInterface $user): string
    {
        $plain = bin2hex(random_bytes(32));

        $stmt = $this->pdo->prepare(
            'INSERT INTO ' . self::TABLES['persistences'] . ' (user_id, code, created_at, updated_at)
             VALUES (:user_id, :code, NOW(6), NOW(6))'
        );
        $stmt->execute(['user_id' => $user->getUserId(), 'code' => $plain]);

        return $plain;
    }

    /**
     * @return list<string>
     */
    private function storedCodes(): array
    {
        return array_map(
            'strval',
            $this->pdo->query('SELECT code FROM ' . self::TABLES['persistences'] . ' ORDER BY id')->fetchAll(\PDO::FETCH_COLUMN),
        );
    }

    private function persistences(): PdoPersistenceRepository
    {
        return new PdoPersistenceRepository($this->pdo, ['table' => self::TABLES['persistences']]);
    }
}
