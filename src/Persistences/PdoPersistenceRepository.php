<?php

declare(strict_types=1);

namespace CrveniZmaj\SentinelAuth\Persistences;

use CrveniZmaj\SentinelAuth\ValidatesCode;
use CrveniZmaj\SentinelAuth\ValidatesIdentifier;

/**
 * U koloni `code` se čuva 'sha256:' + SHA-256 koda, a korisniku (sesija,
 * kolačić) ide sam kod, pa curenje baze ne daje upotrebljive prijave.
 *
 * Verzije do 1.2.x upisivale su kod u čistom obliku. Takvi redovi važe do
 * isteka roka, pa nadogradnja nikoga ne odjavljuje. Prefiks je obavezan:
 * bez njega bi se hash pročitan iz baze mogao poslati kao "stari" čisti kod.
 */
final class PdoPersistenceRepository implements PersistenceRepositoryInterface
{
    /** Prefiks hashiranih kodova u koloni `code`. */
    public const HASH_PREFIX = 'sha256:';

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

    public function check(#[\SensitiveParameter] string $code): ?int
    {
        if (! $this->isValidCode($code)) {
            return null;
        }

        $stmt = $this->pdo->prepare(
            "SELECT user_id FROM {$this->table}
             WHERE code IN (:hashed, :plain) AND created_at > NOW(6) - INTERVAL {$this->expiresMinutes} MINUTE
             LIMIT 1"
        );
        $stmt->bindValue(':hashed', self::hashCode($code), \PDO::PARAM_STR);
        $stmt->bindValue(':plain', $code, \PDO::PARAM_STR);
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
        $stmt->bindValue(':code', self::hashCode($code), \PDO::PARAM_STR);
        $stmt->execute();

        return $code;
    }

    public function forget(#[\SensitiveParameter] string $code): void
    {
        if (! $this->isValidCode($code)) {
            return;
        }

        $stmt = $this->pdo->prepare(
            "DELETE FROM {$this->table} WHERE code IN (:hashed, :plain)"
        );
        $stmt->bindValue(':hashed', self::hashCode($code), \PDO::PARAM_STR);
        $stmt->bindValue(':plain', $code, \PDO::PARAM_STR);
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

    /**
     * Oblik u kojem se kod čuva u koloni `code`. Koristi ga i
     * PdoUserRepository::findByPersistenceCode().
     *
     * @internal
     */
    public static function hashCode(#[\SensitiveParameter] string $code): string
    {
        return self::HASH_PREFIX . hash('sha256', $code);
    }
}
