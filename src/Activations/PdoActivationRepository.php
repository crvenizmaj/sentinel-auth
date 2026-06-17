<?php

declare(strict_types=1);

namespace CrveniZmaj\SentinelAuth\Activations;

final class PdoActivationRepository implements ActivationRepositoryInterface
{
    private readonly string $table;

    /** Koliko minuta je aktivacioni kod važeći. */
    private readonly int $expiresMinutes;

    /**
     * @param array{table?: string, expires_minutes?: int} $config
     */
    public function __construct(
        private readonly \PDO $pdo,
        array $config = [],
    ) {
        $this->table          = $config['table'] ?? 'activations';
        $this->expiresMinutes = $config['expires_minutes'] ?? 1440; // 24h default
    }

    public function create(int $userId): string
    {
        $code = bin2hex(random_bytes(32));

        $stmt = $this->pdo->prepare(
            "INSERT INTO {$this->table} (user_id, code, completed, created_at, updated_at)
             VALUES (:user_id, :code, 0, NOW(6), NOW(6))"
        );
        $stmt->execute(['user_id' => $userId, 'code' => $code]);

        return $code;
    }

    public function exists(int $userId, string $code): bool
    {
        $stmt = $this->pdo->prepare(
            "SELECT 1 FROM {$this->table}
             WHERE user_id = :user_id AND code = :code AND completed = 0
               AND created_at > :not_before
             LIMIT 1"
        );
        $stmt->execute([
            'user_id'    => $userId,
            'code'       => $code,
            'not_before' => $this->expiryThreshold(),
        ]);

        return $stmt->fetchColumn() !== false;
    }

    public function complete(int $userId, string $code): bool
    {
        $stmt = $this->pdo->prepare(
            "UPDATE {$this->table}
             SET completed = 1, completed_at = NOW(6)
             WHERE user_id = :user_id AND code = :code AND completed = 0
               AND created_at > :not_before"
        );
        $stmt->execute([
            'user_id'    => $userId,
            'code'       => $code,
            'not_before' => $this->expiryThreshold(),
        ]);

        return $stmt->rowCount() > 0;
    }

    public function completed(int $userId): bool
    {
        $stmt = $this->pdo->prepare(
            "SELECT 1 FROM {$this->table} WHERE user_id = :user_id AND completed = 1 LIMIT 1"
        );
        $stmt->execute(['user_id' => $userId]);

        return $stmt->fetchColumn() !== false;
    }

    public function removeExpired(): int
    {
        $stmt = $this->pdo->prepare(
            "DELETE FROM {$this->table} WHERE completed = 0 AND created_at <= :not_before"
        );
        $stmt->execute(['not_before' => $this->expiryThreshold()]);

        return $stmt->rowCount();
    }

    public function flush(int $userId): void
    {
        $stmt = $this->pdo->prepare(
            "DELETE FROM {$this->table} WHERE user_id = :user_id"
        );
        $stmt->execute(['user_id' => $userId]);
    }

    private function expiryThreshold(): string
    {
        return (new \DateTimeImmutable())
            ->sub(new \DateInterval("PT{$this->expiresMinutes}M"))
            ->format('Y-m-d H:i:s.u');
    }
}
