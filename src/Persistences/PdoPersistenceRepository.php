<?php

declare(strict_types=1);

namespace CrveniZmaj\SentinelAuth\Persistences;

final class PdoPersistenceRepository implements PersistenceRepositoryInterface
{
    private readonly string $table;

    /**
     * @param array{table?: string} $config
     */
    public function __construct(
        private readonly \PDO $pdo,
        array $config = [],
    ) {
        $this->table = $config['table'] ?? 'persistences';
    }

    public function check(string $code): ?int
    {
        $stmt = $this->pdo->prepare(
            "SELECT user_id FROM {$this->table} WHERE code = :code LIMIT 1"
        );
        $stmt->execute(['code' => $code]);

        $userId = $stmt->fetchColumn();

        return $userId === false ? null : (int) $userId;
    }

    public function persist(int $userId): string
    {
        // 32 bajta -> 64 hex karaktera, kriptografski siguran kod.
        $code = bin2hex(random_bytes(32));

        $stmt = $this->pdo->prepare(
            "INSERT INTO {$this->table} (user_id, code, created_at, updated_at)
             VALUES (:user_id, :code, NOW(6), NOW(6))"
        );
        $stmt->execute(['user_id' => $userId, 'code' => $code]);

        return $code;
    }

    public function forget(string $code): void
    {
        $stmt = $this->pdo->prepare(
            "DELETE FROM {$this->table} WHERE code = :code"
        );
        $stmt->execute(['code' => $code]);
    }

    public function flush(int $userId): void
    {
        $stmt = $this->pdo->prepare(
            "DELETE FROM {$this->table} WHERE user_id = :user_id"
        );
        $stmt->execute(['user_id' => $userId]);
    }
}
