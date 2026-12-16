<?php

declare(strict_types=1);

namespace CrveniZmaj\SentinelAuth\Throttling;

use CrveniZmaj\SentinelAuth\ValidatesIdentifier;

/**
 * Throttle implementacija sa brojačima, za postojeću `throttle` tabelu sa
 * kolonama attempts/suspended/banned (šema starijih CMS instalacija).
 *
 * Jedan red po (type, identifier) gdje je type in {'global','ip','user'}.
 * Za 'global' su user_id i ip oba NULL (jedan singleton red).
 *
 * Šema se NE mijenja - ova klasa radi nad postojećim kolonama
 * (attempts, suspended, banned, last_attempt_at, suspended_at).
 *
 * Čekanje se računa od posljednjeg neuspješnog pokušaja. Uspješna prijava
 * resetuje samo korisnički red; IP i globalni brojač kreću od nule kada od
 * kraja čekanja prođe window_minutes bez novog promašaja. Ban (banned = 1)
 * ne ističe - skida ga administrator.
 */
final class PdoThrottleRepositoryStateful implements ThrottleRepositoryInterface
{
    use ThresholdResolver;
    use ValidatesIdentifier;

    private readonly string $table;

    /** Dužina IPv6 prefiksa po kojem se broji IP nivo (128 = svaka adresa posebno). */
    private readonly int $ipv6Prefix;

    /** @var array<int,int> */
    private readonly array $globalThresholds;
    /** @var array<int,int> */
    private readonly array $ipThresholds;
    /** @var array<int,int> */
    private readonly array $userThresholds;

    private readonly int $globalBanThreshold;
    private readonly int $ipBanThreshold;
    private readonly int $userBanThreshold;

    /** Minute mirovanja nakon kraja čekanja poslije kojih brojač kreće od nule. */
    private readonly int $windowMinutes;

    /**
     * @param array{
     *     table?: string,
     *     window_minutes?: int,
     *     ipv6_prefix?: int,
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
        $this->table      = $this->validateIdentifier($config['table'] ?? 'throttle', 'throttle table');
        $this->ipv6Prefix = $this->validateIpv6Prefix($config['ipv6_prefix'] ?? 64);

        $windowMinutes = $config['window_minutes'] ?? 60;

        if ($windowMinutes <= 0) {
            throw new \InvalidArgumentException('window_minutes mora biti pozitivan broj.');
        }

        $this->windowMinutes = $windowMinutes;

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

        $ip = $this->ipKey($ip);

        foreach ($this->scopes($userId, $ip) as [$type, $userScope, $ipScope, $thresholds, $banThreshold]) {
            $row = $this->findRow($type, $userScope, $ipScope);

            if ($row === null) {
                continue;
            }

            if ((int) ($row['banned'] ?? 0) === 1) {
                // Ban ne ističe sam - skida ga administrator.
                return ThrottleStatus::blocked(
                    0,
                    'Pristup je blokiran zbog previše neuspješnih pokušaja prijave. '
                    . 'Obratite se administratoru da omogući pristup.',
                );
            }

            if ($this->isExpired($row, $thresholds)) {
                continue;
            }

            // Čekanje teče od posljednjeg neuspješnog pokušaja, kao u Log strategiji.
            // Pokušaj tokom blokade se ne upisuje (Sentinel prvo zove check()),
            // pa korisnik ne može sam sebi produžavati blokadu.
            $attempts   = $this->toInt($row['attempts'] ?? 0);
            $retryAfter = $this->resolveDelaySeconds($thresholds, $attempts) - $this->toInt($row['since_last']);

            if ($retryAfter > 0) {
                return ThrottleStatus::blocked($retryAfter, $this->blockedMessage($retryAfter));
            }
        }

        return ThrottleStatus::allowed();
    }

    public function log(?int $userId, string $ip, bool $successful): void
    {
        if (! $this->isValidIp($ip)) {
            return;
        }

        if ($successful) {
            // Uspjeh poništava samo promašaje tog korisnika. IP i globalni
            // brojač ostaju, inače bi napadač prijavom na vlastiti nalog
            // poništavao limit adrese; njih gasi mirovanje (isExpired).
            $row = $userId !== null && $userId > 0 ? $this->findRow('user', $userId, null) : null;

            if ($row !== null
                && ($this->toInt($row['attempts'] ?? 0) !== 0 || (int) ($row['suspended'] ?? 0) !== 0)
            ) {
                $this->resetRow((int) $row['id']);
            }

            return;
        }

        // Redovi se zaključavaju do kraja upisa: istovremeni promašaji bi
        // inače pročitali isti brojač i upisali istu vrijednost, pa bi napadač
        // paralelnim zahtjevima dobio višestruko više pokušaja. Redoslijed
        // zaključavanja je uvijek isti (scopes()), pa nema deadlocka među njima.
        $ownsTransaction = ! $this->pdo->inTransaction();

        if ($ownsTransaction) {
            $this->pdo->beginTransaction();
        }

        try {
            $this->logFailure($userId, $this->ipKey($ip));

            if ($ownsTransaction) {
                $this->pdo->commit();
            }
        } catch (\Throwable $e) {
            if ($ownsTransaction) {
                $this->pdo->rollBack();
            }

            throw $e;
        }
    }

    private function logFailure(?int $userId, string $ip): void
    {
        foreach ($this->scopes($userId, $ip) as [$type, $userScope, $ipScope, $thresholds, $banThreshold]) {
            $row = $this->findRow($type, $userScope, $ipScope, forUpdate: true);

            $previous = $row !== null && ! $this->isExpired($row, $thresholds) ? $this->toInt($row['attempts'] ?? 0) : 0;
            $attempts = $previous + 1;
            $suspend  = $this->resolveDelaySeconds($thresholds, $attempts) > 0 ? 1 : 0;
            $ban      = (int) ($row['banned'] ?? 0) === 1 || $this->isBanThreshold($thresholds, $attempts, $banThreshold) ? 1 : 0;

            if ($row === null) {
                $this->insertRow($type, $userScope, $ipScope, $attempts, $suspend, $ban);
            } else {
                $this->updateRow((int) $row['id'], $attempts, $suspend, $ban);
            }
        }
    }

    /**
     * Brojač je istekao kada je od kraja čekanja prošlo window_minutes bez
     * novog promašaja (ili kada promašaja nikad nije bilo). Mirovanje se mjeri
     * od kraja čekanja, a ne od promašaja, da bi viši pragovi bili dostižni
     * i kada je čekanje duže od prozora.
     *
     * @param array<string,mixed> $row
     * @param array<int,int>      $thresholds
     */
    private function isExpired(array $row, array $thresholds): bool
    {
        if ($row['since_last'] === null) {
            return true;
        }

        $delay = $this->resolveDelaySeconds($thresholds, $this->toInt($row['attempts'] ?? 0));

        return $this->toInt($row['since_last']) >= $delay + $this->windowMinutes * 60;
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
     * Red sa dodatnom kolonom since_last: sekunde od posljednjeg pokušaja,
     * koje računa baza istim satom kojim upisuje last_attempt_at.
     *
     * Ako za isti nivo postoji više redova (istovremeni prvi promašaji, ili
     * redovi koje je upisao Cartalyst Sentinel nad istom tabelom), ORDER BY id
     * osigurava da se uvijek čita i mijenja isti red.
     *
     * @param bool $forUpdate Zaključava red do kraja transakcije (SELECT ... FOR UPDATE).
     *
     * @return array<string,mixed>|null
     */
    private function findRow(string $type, ?int $userId, ?string $ip, bool $forUpdate = false): ?array
    {
        $lock = $forUpdate ? ' FOR UPDATE' : '';

        $stmt = $this->buildStatement(
            $type,
            $userId,
            $ip,
            "SELECT *, TIMESTAMPDIFF(SECOND, last_attempt_at, NOW()) AS since_last
             FROM {$this->table} WHERE %s ORDER BY id LIMIT 1{$lock}",
        );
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
                (:user_id, :type, :ip, :attempts, :suspended, :banned, NOW(),
                 CASE WHEN :suspended2 = 1 THEN NOW() ELSE NULL END, NOW(), NOW())"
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
        $stmt->bindValue(':suspended2', $suspended, \PDO::PARAM_INT);
        $stmt->bindValue(':banned', $banned, \PDO::PARAM_INT);
        $stmt->execute();
    }

    private function updateRow(int $id, int $attempts, int $suspended, int $banned): void
    {
        // suspended_at bilježi kada je red ušao u suspendovano stanje i služi
        // samo kao informacija; čekanje se računa od last_attempt_at.
        // MySQL dodjele u SET izvršava slijeva nadesno, pa suspended_at mora
        // ići prije suspended, dok kolona još ima staru vrijednost.
        $stmt = $this->pdo->prepare(
            "UPDATE {$this->table}
             SET suspended_at = CASE WHEN :suspended2 = 1 AND suspended = 0 THEN NOW() ELSE suspended_at END,
                 attempts = :attempts,
                 suspended = :suspended,
                 banned = :banned,
                 last_attempt_at = NOW(),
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
}
