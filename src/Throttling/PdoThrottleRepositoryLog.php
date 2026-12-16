<?php

declare(strict_types=1);

namespace CrveniZmaj\SentinelAuth\Throttling;

use CrveniZmaj\SentinelAuth\ValidatesIdentifier;

/**
 * Throttle implementacija koja vodi log promašaja (podrazumijevana strategija).
 *
 * Log neuspješnih pokušaja: svaki NEUSPJEŠAN pokušaj upisuje jedan red
 * (type='login_failed', user_id, ip, created_at). Uspješan pokušaj ne upisuje
 * red, nego briše ranije neuspješne pokušaje tog korisnika, pa korisnik koji
 * se na kraju sjeti lozinke kreće od nule.
 *
 * Pravila blokade (pragovi su [broj pokušaja u prozoru => čekanje u sekundama]):
 *  - "user": pokušaji vezani za pronađenog korisnika; čeka samo taj korisnik.
 *  - "ip": svi neuspješni pokušaji sa adrese, bez obzira na korisnika. Prag je
 *    namjerno viši od korisničkog, da jedan korisnik koji griješi lozinku ne
 *    blokira ostale koji dijele istu adresu.
 *  - "global": svi neuspješni pokušaji na instanci.
 * Čekanje se računa od POSLJEDNJEG neuspješnog pokušaja, a ne traje dok
 * pokušaji ne ispadnu iz prozora.
 *
 * Prednost nad stateful pristupom: nema race condition-a na UPDATE istog reda
 * pod konkurentnim pokušajima, i prirodno je auditable.
 *
 * Napomena o "banu": log-based pristup nema trajno "banned" stanje. Kada broj
 * pokušaja u prozoru dosegne $banThreshold, upisuje se red tipa 'ban' i nivo
 * je blokiran $banRetryAfterSeconds od tog upisa - privremena mjera. STVARNI
 * trajni ban (npr. zloupotreba naloga) treba rješavati na nivou aplikacije
 * (npr. status kolona na `users` tabeli), ne ovdje.
 */
final class PdoThrottleRepositoryLog implements ThrottleRepositoryInterface
{
    use ThresholdResolver;
    use ValidatesIdentifier;

    private readonly string $table;

    /** Dužina IPv6 prefiksa po kojem se broji IP nivo (128 = svaka adresa posebno). */
    private readonly int $ipv6Prefix;

    /** Sliding window u minutama - koliko unazad se broje pokušaji. */
    private readonly int $windowMinutes;

    /** @var array<int,int> */
    private readonly array $globalThresholds;
    /** @var array<int,int> */
    private readonly array $ipThresholds;
    /** @var array<int,int> */
    private readonly array $userThresholds;

    private readonly int $globalBanThreshold;
    private readonly int $ipBanThreshold;
    private readonly int $userBanThreshold;

    /** Retry-after (sekunde) vraćen kad je dosegnut "ban" prag. */
    private readonly int $banRetryAfterSeconds;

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
     *     ban_retry_after_seconds?: int,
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
        // Nakon 20. promašaja adresa čeka 5 min po pokušaju, pa u prozoru od
        // 60 min stiže do ~30 promašaja - tu je ban. Viši nivo sa čekanjem od
        // sat vremena ne bi djelovao: za to vrijeme promašaji ispadnu iz prozora.
        $this->ipThresholds = $this->validateThresholds($config['ip_thresholds'] ?? [
            20 => 300,
        ]);
        $this->userThresholds = $this->validateThresholds($config['user_thresholds'] ?? [
            5  => 60,
            10 => 900,
        ]);

        $this->globalBanThreshold   = max(0, $config['global_ban_threshold'] ?? 0);
        $this->ipBanThreshold       = max(0, $config['ip_ban_threshold'] ?? 30);
        $this->userBanThreshold     = max(0, $config['user_ban_threshold'] ?? 0);
        $this->banRetryAfterSeconds = max(1, $config['ban_retry_after_seconds'] ?? 86400); // 24h default
    }

    public function check(?int $userId, string $ip): ThrottleStatus
    {
        if (! $this->isValidIp($ip)) {
            return ThrottleStatus::blocked(60, 'Nevažeći zahtjev.');
        }

        $ip = $this->ipKey($ip);

        foreach ($this->scopes($userId, $ip) as [$userScope, $ipScope, $thresholds]) {
            $sinceBan = $this->secondsSinceBan($userScope, $ipScope);

            if ($sinceBan !== null) {
                $retryAfter = max(1, $this->banRetryAfterSeconds - $sinceBan);

                return ThrottleStatus::blocked($retryAfter, $this->blockedMessage($retryAfter));
            }

            [$count, $sinceLast] = $this->attempts($userScope, $ipScope);

            // Čekanje teče od posljednjeg neuspješnog pokušaja.
            $retryAfter = $this->resolveDelaySeconds($thresholds, $count) - $sinceLast;

            if ($retryAfter > 0) {
                return ThrottleStatus::blocked($retryAfter, $this->blockedMessage($retryAfter));
            }
        }

        return ThrottleStatus::allowed();
    }

    public function log(?int $userId, string $ip, bool $successful): void
    {
        if ($successful) {
            // Uspješna prijava poništava ranije neuspješne pokušaje tog korisnika.
            if ($userId !== null) {
                $stmt = $this->pdo->prepare(
                    "DELETE FROM {$this->table} WHERE type = 'login_failed' AND user_id = :user_id"
                );
                $stmt->bindValue(':user_id', $userId, \PDO::PARAM_INT);
                $stmt->execute();
            }

            return;
        }

        if (! $this->isValidIp($ip)) {
            return;
        }

        $ip = $this->ipKey($ip);

        $stmt = $this->pdo->prepare(
            "INSERT INTO {$this->table} (type, user_id, ip, created_at)
             VALUES ('login_failed', :user_id, :ip, NOW(6))"
        );

        if ($userId === null) {
            $stmt->bindValue(':user_id', null, \PDO::PARAM_NULL);
        } else {
            $stmt->bindValue(':user_id', $userId, \PDO::PARAM_INT);
        }

        $stmt->bindValue(':ip', $ip, \PDO::PARAM_STR);
        $stmt->execute();

        $this->recordBans($userId, $ip);
    }

    /**
     * Briše promašaje koji su ispali iz prozora i istekle ban redove (npr. iz
     * cron-a) i vraća broj obrisanih redova. Na blokade ne utiče - briše samo
     * redove koje check() ionako više ne gleda.
     */
    public function removeExpired(): int
    {
        $stmt = $this->pdo->prepare(
            "DELETE FROM {$this->table}
             WHERE (type = 'login_failed' AND created_at < NOW(6) - INTERVAL {$this->windowMinutes} MINUTE)
                OR (type = 'ban' AND created_at < NOW(6) - INTERVAL {$this->banRetryAfterSeconds} SECOND)"
        );
        $stmt->execute();

        return $stmt->rowCount();
    }

    /**
     * Kada broj promašaja u prozoru dosegne ban prag, upisuje red tipa 'ban'
     * za taj nivo. Blokada traje ban_retry_after_seconds od tog upisa, i kada
     * je to duže od prozora u kojem se broje promašaji.
     */
    private function recordBans(?int $userId, string $ip): void
    {
        foreach ($this->scopes($userId, $ip) as [$userScope, $ipScope, $thresholds, $banThreshold]) {
            if ($banThreshold <= 0) {
                continue;
            }

            [$count] = $this->attempts($userScope, $ipScope);

            if (! $this->isBanThreshold($thresholds, $count, $banThreshold)
                || $this->secondsSinceBan($userScope, $ipScope) !== null
            ) {
                continue;
            }

            $stmt = $this->pdo->prepare(
                "INSERT INTO {$this->table} (type, user_id, ip, created_at)
                 VALUES ('ban', :user_id, :ip, NOW(6))"
            );
            $stmt->bindValue(':user_id', $userScope, $userScope === null ? \PDO::PARAM_NULL : \PDO::PARAM_INT);
            $stmt->bindValue(':ip', $ipScope, $ipScope === null ? \PDO::PARAM_NULL : \PDO::PARAM_STR);
            $stmt->execute();
        }
    }

    /**
     * Sekunde od upisa ban reda za tačno ovaj nivo (korisnik, adresa ili
     * globalno), ili null ako ban nije aktivan.
     */
    private function secondsSinceBan(?int $userId, ?string $ip): ?int
    {
        $conditions = [
            "type = 'ban'",
            "created_at >= NOW(6) - INTERVAL {$this->banRetryAfterSeconds} SECOND",
            $userId === null ? 'user_id IS NULL' : 'user_id = :user_id',
            $ip === null ? 'ip IS NULL' : 'ip = :ip',
        ];

        $where = implode(' AND ', $conditions);

        $stmt = $this->pdo->prepare(
            "SELECT TIMESTAMPDIFF(SECOND, MAX(created_at), NOW(6)) FROM {$this->table} WHERE {$where}"
        );

        if ($userId !== null) {
            $stmt->bindValue(':user_id', $userId, \PDO::PARAM_INT);
        }

        if ($ip !== null) {
            $stmt->bindValue(':ip', $ip, \PDO::PARAM_STR);
        }

        $stmt->execute();

        $since = $stmt->fetchColumn();

        // MAX() nad praznim skupom vraća NULL - ban nije aktivan.
        return $since === null || $since === false ? null : max(0, (int) $since);
    }

    /**
     * @return list<array{0: ?int, 1: ?string, 2: array<int,int>, 3: int}>
     */
    private function scopes(?int $userId, string $ip): array
    {
        $scopes = [
            [null, null, $this->globalThresholds, $this->globalBanThreshold],
        ];

        if ($userId !== null && $userId > 0) {
            $scopes[] = [$userId, null, $this->userThresholds, $this->userBanThreshold];
        }

        $scopes[] = [null, $ip, $this->ipThresholds, $this->ipBanThreshold];

        return $scopes;
    }

    /**
     * Broj neuspješnih pokušaja u prozoru i sekunde protekle od posljednjeg.
     * Prozor i proteklo vrijeme računa baza, istim satom kojim upisuje created_at.
     *
     * @return array{0: int, 1: int}
     */
    private function attempts(?int $userId, ?string $ip): array
    {
        $conditions = [
            "type = 'login_failed'",
            "created_at >= NOW(6) - INTERVAL {$this->windowMinutes} MINUTE",
        ];

        if ($userId !== null) {
            $conditions[] = 'user_id = :user_id';
        }

        if ($ip !== null) {
            $conditions[] = 'ip = :ip';
        }

        $where = implode(' AND ', $conditions);

        $stmt = $this->pdo->prepare(
            "SELECT COUNT(*) AS attempts, TIMESTAMPDIFF(SECOND, MAX(created_at), NOW(6)) AS since_last
             FROM {$this->table} WHERE {$where}"
        );

        if ($userId !== null) {
            $stmt->bindValue(':user_id', $userId, \PDO::PARAM_INT);
        }

        if ($ip !== null) {
            $stmt->bindValue(':ip', $ip, \PDO::PARAM_STR);
        }

        $stmt->execute();

        $row = $stmt->fetch(\PDO::FETCH_ASSOC);

        if (! is_array($row) || ! is_numeric($row['attempts'] ?? null)) {
            throw new \UnexpectedValueException('COUNT(*) upit nije vratio numeričku vrijednost - neočekivano stanje.');
        }

        // since_last je NULL kada u prozoru nema pokušaja.
        return [(int) $row['attempts'], max(0, (int) ($row['since_last'] ?? 0))];
    }
}
