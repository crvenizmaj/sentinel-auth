<?php

declare(strict_types=1);

namespace CrveniZmaj\SentinelAuth\Persistences;

use CrveniZmaj\SentinelAuth\ValidatesIdentifier;

final class PdoPersistenceRepository implements PersistenceRepositoryInterface
{
    use ValidatesIdentifier;

    private readonly string $table;

    /**
     * @param array{table?: string} $config
     */
    public function __construct(
        private readonly \PDO $pdo,
        array $config = [],
    ) {
        $this->table = $this->validateIdentifier($config['table'] ?? 'persistences', 'persistences table');
    }

    public function check(string $code): ?int
    {
        if (! $this->isValidCode($code)) {
            return null;
        }

        $stmt = $this->pdo->prepare(
            "SELECT user_id FROM {$this->table} WHERE code = :code LIMIT 1"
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

    private function isValidCode(string $code): bool
    {
        return preg_match('/^[a-f0-9]{64}$/', $code) === 1;
    }
}
