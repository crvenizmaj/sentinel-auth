<?php

declare(strict_types=1);

namespace CrveniZmaj\SentinelAuth\Reminders;

use CrveniZmaj\SentinelAuth\ValidatesCode;
use CrveniZmaj\SentinelAuth\ValidatesIdentifier;

/**
 * U koloni `code` se čuva SHA-256 koda, a korisniku se šalje sam kod, pa
 * curenje baze ne daje upotrebljive linkove za reset lozinke.
 */
final class PdoReminderRepository implements ReminderRepositoryInterface
{
    use ValidatesCode;
    use ValidatesIdentifier;

    private readonly string $table;

    /** Koliko minuta je reset-lozinke kod važeći. */
    private readonly int $expiresMinutes;

    /**
     * @param array{table?: string, expires_minutes?: int} $config
     */
    public function __construct(
        private readonly \PDO $pdo,
        array $config = [],
    ) {
        $this->table = $this->validateIdentifier($config['table'] ?? 'reminders', 'reminders table');

        $expiresMinutes = $config['expires_minutes'] ?? 60; // 1h default

        if ($expiresMinutes <= 0) {
            throw new \InvalidArgumentException('expires_minutes mora biti pozitivan broj.');
        }

        $this->expiresMinutes = $expiresMinutes;
    }

    public function create(int $userId): string
    {
        if ($userId <= 0) {
            throw new \InvalidArgumentException('userId mora biti pozitivan cijeli broj.');
        }

        // Važi samo posljednji zatraženi kod - stariji linkovi iz emailova
        // (npr. iz ranije kompromitovanog sandučeta) prestaju da rade.
        $stmt = $this->pdo->prepare(
            "DELETE FROM {$this->table} WHERE user_id = :user_id AND completed = 0"
        );
        $stmt->bindValue(':user_id', $userId, \PDO::PARAM_INT);
        $stmt->execute();

        $code = bin2hex(random_bytes(32));

        $stmt = $this->pdo->prepare(
            "INSERT INTO {$this->table} (user_id, code, completed, created_at, updated_at)
             VALUES (:user_id, :code, 0, NOW(6), NOW(6))"
        );
        $stmt->bindValue(':user_id', $userId, \PDO::PARAM_INT);
        $stmt->bindValue(':code', hash('sha256', $code), \PDO::PARAM_STR);
        $stmt->execute();

        return $code;
    }

    public function exists(int $userId, #[\SensitiveParameter] string $code): bool
    {
        if (! $this->isValidCode($code)) {
            return false;
        }

        $stmt = $this->pdo->prepare(
            "SELECT 1 FROM {$this->table}
             WHERE user_id = :user_id AND code = :code AND completed = 0
               AND created_at > NOW(6) - INTERVAL {$this->expiresMinutes} MINUTE
             LIMIT 1"
        );
        $stmt->bindValue(':user_id', $userId, \PDO::PARAM_INT);
        $stmt->bindValue(':code', hash('sha256', $code), \PDO::PARAM_STR);
        $stmt->execute();

        return $stmt->fetchColumn() !== false;
    }

    public function complete(int $userId, #[\SensitiveParameter] string $code): bool
    {
        if (! $this->isValidCode($code)) {
            return false;
        }

        $stmt = $this->pdo->prepare(
            "UPDATE {$this->table}
             SET completed = 1, completed_at = NOW(6)
             WHERE user_id = :user_id AND code = :code AND completed = 0
               AND created_at > NOW(6) - INTERVAL {$this->expiresMinutes} MINUTE"
        );
        $stmt->bindValue(':user_id', $userId, \PDO::PARAM_INT);
        $stmt->bindValue(':code', hash('sha256', $code), \PDO::PARAM_STR);
        $stmt->execute();

        return $stmt->rowCount() > 0;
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
            "DELETE FROM {$this->table} WHERE completed = 0 AND created_at <= NOW(6) - INTERVAL {$this->expiresMinutes} MINUTE"
        );
        $stmt->execute();

        return $stmt->rowCount();
    }
}
