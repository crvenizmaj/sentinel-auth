<?php

declare(strict_types=1);

namespace CrveniZmaj\SentinelAuth\Persistences;

use CrveniZmaj\SentinelAuth\ValidatesCode;
use CrveniZmaj\SentinelAuth\ValidatesIdentifier;

final class PdoPersistenceRepository implements PersistenceRepositoryInterface
{
    use ValidatesCode;
    use ValidatesIdentifier;

    private readonly string $table;

    /** Koliko minuta od izdavanja je persistence kod važeći. */
    private readonly int $expiresMinutes;

    /**
     * @param array{table?: string, expires_minutes?: int} $config
     */
    public function __construct(
        private readonly \PDO $pdo,
        array $config = [],
    ) {
        $this->table = $this->validateIdentifier($config['table'] ?? 'persistences', 'persistences table');

        $expiresMinutes = $config['expires_minutes'] ?? 43200; // 30 dana default

        if ($expiresMinutes <= 0) {
            throw new \InvalidArgumentException('expires_minutes mora biti pozitivan broj.');
        }

        $this->expiresMinutes = $expiresMinutes;
    }

    public function check(string $code): ?int
    {
        if (! $this->isValidCode($code)) {
            return null;
        }

        $stmt = $this->pdo->prepare(
            "SELECT user_id FROM {$this->table}
             WHERE code = :code AND created_at > NOW(6) - INTERVAL {$this->expiresMinutes} MINUTE
             LIMIT 1"
        );
        $stmt->bindValue(':code', $code, \PDO::PARAM_STR);
        $stmt->execute();

        $userId = $stmt->fetchColumn();

        if ($userId === false) {
            return null;
        }

        // Eksplicitna provjera tipa na podatku iz baze - ako je kolona
        // nekim povredom šeme vraćena kao nešto neočekivano, ne želimo
        // tiho propagirati netačan tip kroz ostatak aplikacije.
        if (! is_numeric($userId)) {
            throw new \UnexpectedValueException('user_id iz persistences tabele nije numerička vrijednost.');
        }

        return (int) $userId;
    }

    public function persist(int $userId): string
    {
        if ($userId <= 0) {
            throw new \InvalidArgumentException('userId mora biti pozitivan cijeli broj.');
        }

        // 32 bajta -> 64 hex karaktera, kriptografski siguran kod.
        $code = bin2hex(random_bytes(32));

        $stmt = $this->pdo->prepare(
            "INSERT INTO {$this->table} (user_id, code, created_at, updated_at)
             VALUES (:user_id, :code, NOW(6), NOW(6))"
        );
        $stmt->bindValue(':user_id', $userId, \PDO::PARAM_INT);
        $stmt->bindValue(':code', $code, \PDO::PARAM_STR);
        $stmt->execute();

        return $code;
    }

    public function forget(string $code): void
    {
        if (! $this->isValidCode($code)) {
            return;
        }

        $stmt = $this->pdo->prepare(
            "DELETE FROM {$this->table} WHERE code = :code"
        );
        $stmt->bindValue(':code', $code, \PDO::PARAM_STR);
        $stmt->execute();
    }

    public function flush(int $userId): void
    {
        $stmt = $this->pdo->prepare(
            "DELETE FROM {$this->table} WHERE user_id = :user_id"
        );
        $stmt->bindValue(':user_id', $userId, \PDO::PARAM_INT);
        $stmt->execute();
    }

    public function removeExpired(): int
    {
        $stmt = $this->pdo->prepare(
            "DELETE FROM {$this->table} WHERE created_at <= NOW(6) - INTERVAL {$this->expiresMinutes} MINUTE"
        );
        $stmt->execute();

        return $stmt->rowCount();
    }
}
