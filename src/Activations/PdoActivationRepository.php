<?php

declare(strict_types=1);

namespace CrveniZmaj\SentinelAuth\Activations;

use CrveniZmaj\SentinelAuth\ValidatesIdentifier;

final class PdoActivationRepository implements ActivationRepositoryInterface
{
    use ValidatesIdentifier;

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
        $this->table = $this->validateIdentifier($config['table'] ?? 'activations', 'activations table');

        $expiresMinutes = $config['expires_minutes'] ?? 1440; // 24h default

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

        $code = bin2hex(random_bytes(32));

        $stmt = $this->pdo->prepare(
            "INSERT INTO {$this->table} (user_id, code, completed, created_at, updated_at)
             VALUES (:user_id, :code, 0, NOW(6), NOW(6))"
        );
        $stmt->bindValue(':user_id', $userId, \PDO::PARAM_INT);
        $stmt->bindValue(':code', $code, \PDO::PARAM_STR);
        $stmt->execute();

        return $code;
    }

    public function exists(int $userId, string $code): bool
    {
        if (! $this->isValidCode($code)) {
            return false;
        }

        $stmt = $this->pdo->prepare(
            "SELECT 1 FROM {$this->table}
             WHERE user_id = :user_id AND code = :code AND completed = 0
               AND created_at > :not_before
             LIMIT 1"
        );
        $stmt->bindValue(':user_id', $userId, \PDO::PARAM_INT);
        $stmt->bindValue(':code', $code, \PDO::PARAM_STR);
        $stmt->bindValue(':not_before', $this->expiryThreshold(), \PDO::PARAM_STR);
        $stmt->execute();

        return $stmt->fetchColumn() !== false;
    }

    public function complete(int $userId, string $code): bool
    {
        if (! $this->isValidCode($code)) {
            return false;
        }

        $stmt = $this->pdo->prepare(
            "UPDATE {$this->table}
             SET completed = 1, completed_at = NOW(6)
             WHERE user_id = :user_id AND code = :code AND completed = 0
               AND created_at > :not_before"
        );
        $stmt->bindValue(':user_id', $userId, \PDO::PARAM_INT);
        $stmt->bindValue(':code', $code, \PDO::PARAM_STR);
        $stmt->bindValue(':not_before', $this->expiryThreshold(), \PDO::PARAM_STR);
        $stmt->execute();

        return $stmt->rowCount() > 0;
    }

    public function completed(int $userId): bool
    {
        $stmt = $this->pdo->prepare(
            "SELECT 1 FROM {$this->table} WHERE user_id = :user_id AND completed = 1 LIMIT 1"
        );
        $stmt->bindValue(':user_id', $userId, \PDO::PARAM_INT);
        $stmt->execute();

        return $stmt->fetchColumn() !== false;
    }

    public function removeExpired(): int
    {
        $stmt = $this->pdo->prepare(
            "DELETE FROM {$this->table} WHERE completed = 0 AND created_at <= :not_before"
        );
        $stmt->bindValue(':not_before', $this->expiryThreshold(), \PDO::PARAM_STR);
        $stmt->execute();

        return $stmt->rowCount();
    }

    public function flush(int $userId): void
    {
        $stmt = $this->pdo->prepare(
            "DELETE FROM {$this->table} WHERE user_id = :user_id"
        );
        $stmt->bindValue(':user_id', $userId, \PDO::PARAM_INT);
        $stmt->execute();
    }

    /**
     * Kod se generiše interno sa bin2hex(random_bytes(32)) -> tačno 64 hex
     * karaktera. Provjera formata na ULASKU (prije slanja u SQL) sprečava
     * da neočekivan/predugačak/malformiran string ikad stigne do upita -
     * ovo nije zaštita od SQL injection-a (parametri su već bind-ovani),
     * već "fail fast" provjera ulaznih podataka.
     */
    private function isValidCode(string $code): bool
    {
        return preg_match('/^[a-f0-9]{64}$/', $code) === 1;
    }

    private function expiryThreshold(): string
    {
        return (new \DateTimeImmutable())
            ->sub(new \DateInterval("PT{$this->expiresMinutes}M"))
            ->format('Y-m-d H:i:s.u');
    }
}
