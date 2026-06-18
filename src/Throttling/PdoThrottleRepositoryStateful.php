<?php

declare(strict_types=1);

namespace CrveniZmaj\SentinelAuth\Throttling;

use CrveniZmaj\SentinelAuth\ValidatesIdentifier;

/**
 * Throttle implementacija za postojeću `nnadmin.throttle` šemu (CMS, produkcija).
 *
 * Jedan red po (type, identifier) gdje je type in {'global','ip','user'}.
 * Za 'global' su user_id i ip oba NULL (jedan singleton red).
 *
 * Šema se NE mijenja - ova klasa radi nad postojećim kolonama
 * (attempts, suspended, banned, last_attempt_at, suspended_at).
 */
final class PdoThrottleRepositoryStateful implements ThrottleRepositoryInterface
{
    use ThresholdResolver;
    use ValidatesIdentifier;

    private readonly string $table;

    /** @var array<int,int> */
    private readonly array $globalThresholds;
    /** @var array<int,int> */
    private readonly array $ipThresholds;
    /** @var array<int,int> */
    private readonly array $userThresholds;

    private readonly int $globalBanThreshold;
    private readonly int $ipBanThreshold;
    private readonly int $userBanThreshold;

    /** Maksimalna dužina IP stringa koju prihvatamo (IPv6 max je 45 karaktera). */
    private const MAX_IP_LENGTH = 45;

    /**
     * @param array{
     *     table?: string,
     *     global_thresholds?: array<int,int>,
     *     ip_thresholds?: array<int,int>,
     *     user_thresholds?: array<int,int>,
     *     global_ban_threshold?: int,
     *     ip_ban_threshold?: int,
     *     user_ban_threshold?: int,
     * } $config
     */
    public function __construct(
        private readonly \PDO $pdo,
        array $config = [],
    ) {
        $this->table = $this->validateIdentifier($config['table'] ?? 'throttle', 'throttle table');

        $this->globalThresholds = $this->validateThresholds($config['global_thresholds'] ?? [
            500  => 60,
            1000 => 300,
        ]);
        $this->ipThresholds = $this->validateThresholds($config['ip_thresholds'] ?? [
            5  => 60,
            10 => 300,
            20 => 3600,
        ]);
        $this->userThresholds = $this->validateThresholds($config['user_thresholds'] ?? [
            5  => 60,
            10 => 900,
        ]);

        $this->globalBanThreshold = max(0, $config['global_ban_threshold'] ?? 0);
        $this->ipBanThreshold     = max(0, $config['ip_ban_threshold'] ?? 50);
        $this->userBanThreshold   = max(0, $config['user_ban_threshold'] ?? 0);
    }

    public function check(?int $userId, string $ip): ThrottleStatus
    {
        if (! $this->isValidIp($ip)) {
            // Nevažeći IP format - blokiramo defanzivno radije nego propustimo
            // nešto neočekivano kroz throttle logiku.
            return ThrottleStatus::blocked(60, 'Nevažeći zahtjev.');
        }

        foreach ($this->scopes($userId, $ip) as [$type, $userScope, $ipScope, $thresholds, $banThreshold]) {
            $row = $this->findRow($type, $userScope, $ipScope);

            if ($row === null) {
                continue;
            }

            if ((int) ($row['banned'] ?? 0) === 1) {
                return ThrottleStatus::blocked(0, "Zabranjen pristup ({$type}). Kontaktirajte podršku.");
            }

            $attempts = $this->toInt($row['attempts'] ?? 0);

            $delay = $this->resolveDelaySeconds($thresholds, $attempts);

            if ($delay > 0 && ($row['suspended_at'] ?? null) !== null) {
                $suspendedAt = new \DateTimeImmutable((string) $row['suspended_at']);
                $retryAt     = $suspendedAt->add(new \DateInterval("PT{$delay}S"));
                $now         = new \DateTimeImmutable();

                if ($retryAt > $now) {
                    $retryAfter = $retryAt->getTimestamp() - $now->getTimestamp();

                    return ThrottleStatus::blocked($retryAfter, "Previše pokušaja ({$type}). Pokušajte kasnije.");
                }
            }
        }

        return ThrottleStatus::allowed();
    }

    public function log(?int $userId, string $ip, bool $successful): void
    {
        if (! $this->isValidIp($ip)) {
            return;
        }

        foreach ($this->scopes($userId, $ip) as [$type, $userScope, $ipScope, $thresholds, $banThreshold]) {
            $row = $this->findRow($type, $userScope, $ipScope);

            if ($successful) {
                if ($row !== null && ($this->toInt($row['attempts'] ?? 0) !== 0 || (int) ($row['suspended'] ?? 0) !== 0)) {
                    $this->resetRow((int) $row['id']);
                }

                continue;
            }

            $attempts = $row !== null ? $this->toInt($row['attempts'] ?? 0) + 1 : 1;
            $suspend  = $this->resolveDelaySeconds($thresholds, $attempts) > 0 ? 1 : 0;
            $ban      = $this->isBanThreshold($thresholds, $attempts, $banThreshold) ? 1 : 0;

            if ($row === null) {
                $this->insertRow($type, $userScope, $ipScope, $attempts, $suspend, $ban);
            } else {
                $this->updateRow((int) $row['id'], $attempts, $suspend, $ban);
            }
        }
    }

    /**
     * @return list<array{0: string, 1: ?int, 2: ?string, 3: array<int,int>, 4: int}>
     */
    private function scopes(?int $userId, string $ip): array
    {
        $scopes = [
            ['global', null, null, $this->globalThresholds, $this->globalBanThreshold],
            ['ip', null, $ip, $this->ipThresholds, $this->ipBanThreshold],
        ];

        if ($userId !== null && $userId > 0) {
            $scopes[] = ['user', $userId, null, $this->userThresholds, $this->userBanThreshold];
        }

        return $scopes;
    }

    /**
     * @return array<string,mixed>|null
     */
    private function findRow(string $type, ?int $userId, ?string $ip): ?array
    {
        $conditions = ['type = :type'];

        $stmt = $this->buildStatement($type, $userId, $ip, "SELECT * FROM {$this->table} WHERE %s LIMIT 1");
        $stmt->execute();

        $row = $stmt->fetch(\PDO::FETCH_ASSOC);

        return $row === false ? null : $row;
    }

    /**
     * Sastavlja prepared statement sa dinamičkim WHERE uslovima (user_id/ip
     * mogu biti IS NULL ili = :param) - svi placeholderi se bind-uju
     * eksplicitno s tipom, nikad string interpolacijom vrijednosti.
     */
    private function buildStatement(string $type, ?int $userId, ?string $ip, string $sqlTemplate): \PDOStatement
    {
        $conditions = ['type = :type'];

        if ($userId === null) {
            $conditions[] = 'user_id IS NULL';
        } else {
            $conditions[] = 'user_id = :user_id';
        }

        if ($ip === null) {
            $conditions[] = 'ip IS NULL';
        } else {
            $conditions[] = 'ip = :ip';
        }

        $where = implode(' AND ', $conditions);
        $sql   = sprintf($sqlTemplate, $where);

        $stmt = $this->pdo->prepare($sql);
        $stmt->bindValue(':type', $type, \PDO::PARAM_STR);

        if ($userId !== null) {
            $stmt->bindValue(':user_id', $userId, \PDO::PARAM_INT);
        }

        if ($ip !== null) {
            $stmt->bindValue(':ip', $ip, \PDO::PARAM_STR);
        }

        return $stmt;
    }

    private function insertRow(string $type, ?int $userId, ?string $ip, int $attempts, int $suspended, int $banned): void
    {
        $stmt = $this->pdo->prepare(
            "INSERT INTO {$this->table}
                (user_id, type, ip, attempts, suspended, banned, last_attempt_at, suspended_at, created_at, updated_at)
             VALUES
                (:user_id, :type, :ip, :attempts, :suspended, :banned, NOW(), :suspended_at, NOW(), NOW())"
        );

        if ($userId === null) {
            $stmt->bindValue(':user_id', null, \PDO::PARAM_NULL);
        } else {
            $stmt->bindValue(':user_id', $userId, \PDO::PARAM_INT);
        }

        $stmt->bindValue(':type', $type, \PDO::PARAM_STR);

        if ($ip === null) {
            $stmt->bindValue(':ip', null, \PDO::PARAM_NULL);
        } else {
            $stmt->bindValue(':ip', $ip, \PDO::PARAM_STR);
        }

        $stmt->bindValue(':attempts', $attempts, \PDO::PARAM_INT);
        $stmt->bindValue(':suspended', $suspended, \PDO::PARAM_INT);
        $stmt->bindValue(':banned', $banned, \PDO::PARAM_INT);

        if ($suspended === 1) {
            $stmt->bindValue(':suspended_at', (new \DateTimeImmutable())->format('Y-m-d H:i:s'), \PDO::PARAM_STR);
        } else {
            $stmt->bindValue(':suspended_at', null, \PDO::PARAM_NULL);
        }

        $stmt->execute();
    }

    private function updateRow(int $id, int $attempts, int $suspended, int $banned): void
    {
        // suspended_at se osvježava SAMO kad pokušaj prelazi u suspendovano stanje
        // (ne na svaki failed pokušaj dok je već suspendovan) - inače bi korisnik
        // mogao "produžavati" svoju vlastitu blokadu unedogled slanjem pokušaja.
        $stmt = $this->pdo->prepare(
            "UPDATE {$this->table}
             SET attempts = :attempts,
                 suspended = :suspended,
                 banned = :banned,
                 last_attempt_at = NOW(),
                 suspended_at = CASE WHEN :suspended2 = 1 AND suspended = 0 THEN NOW() ELSE suspended_at END,
                 updated_at = NOW()
             WHERE id = :id"
        );
        $stmt->bindValue(':attempts', $attempts, \PDO::PARAM_INT);
        $stmt->bindValue(':suspended', $suspended, \PDO::PARAM_INT);
        $stmt->bindValue(':suspended2', $suspended, \PDO::PARAM_INT);
        $stmt->bindValue(':banned', $banned, \PDO::PARAM_INT);
        $stmt->bindValue(':id', $id, \PDO::PARAM_INT);
        $stmt->execute();
    }

    private function resetRow(int $id): void
    {
        $stmt = $this->pdo->prepare(
            "UPDATE {$this->table}
             SET attempts = 0, suspended = 0, suspended_at = NULL, updated_at = NOW()
             WHERE id = :id"
        );
        $stmt->bindValue(':id', $id, \PDO::PARAM_INT);
        $stmt->execute();
    }

    private function isValidIp(string $ip): bool
    {
        if ($ip === '' || strlen($ip) > self::MAX_IP_LENGTH) {
            return false;
        }

        return filter_var($ip, FILTER_VALIDATE_IP) !== false;
    }

    /**
     * Podaci iz baze (npr. `attempts`) mogu teoretski stići kao string
     * (zavisno od PDO drivera/fetch moda) - eksplicitna konverzija sa
     * provjerom, umjesto tihog (int) cast-a koji bi npr. pretvorio
     * neispravan/korumpiran string u 0 bez upozorenja.
     */
    private function toInt(mixed $value): int
    {
        if (is_int($value)) {
            return $value;
        }

        if (is_string($value) && is_numeric($value)) {
            return (int) $value;
        }

        throw new \UnexpectedValueException('Očekivana numerička vrijednost iz throttle tabele, dobijeno: ' . get_debug_type($value));
    }

    /**
     * @param array<int,int> $thresholds
     *
     * @return array<int,int>
     */
    private function validateThresholds(array $thresholds): array
    {
        foreach ($thresholds as $key => $value) {
            if (! is_int($key) || $key < 0 || ! is_int($value) || $value < 0) {
                throw new \InvalidArgumentException('Threshold konfiguracija mora biti array<non-negative-int, non-negative-int>.');
            }
        }

        return $thresholds;
    }
}
