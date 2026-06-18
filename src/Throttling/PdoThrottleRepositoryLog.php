<?php

declare(strict_types=1);

namespace CrveniZmaj\SentinelAuth\Throttling;

use CrveniZmaj\SentinelAuth\ValidatesIdentifier;

/**
 * Throttle implementacija za `auth_public.throttle` šemu (Auth Service, novo).
 *
 * Append-only log: svaki NEUSPJEŠAN pokušaj upisuje jedan red
 * (type='login_failed', user_id, ip, created_at). Uspješan pokušaj NE upisuje
 * red (nema potrebe za "reset" - sliding window prirodno "zaboravlja" stare pokušaje).
 *
 * Prednost nad stateful pristupom: nema race condition-a na UPDATE istog reda
 * pod konkurentnim pokušajima (samo INSERT-i), i prirodno je auditable.
 *
 * Napomena o "banu": log-based pristup nema trajno "banned" stanje. Ako broj
 * pokušaja u prozoru pređe $banThreshold, vraćamo veoma dug retryAfter kao
 * privremenu mjeru - za STVARNI trajni ban (npr. zloupotreba naloga), to treba
 * rješavati na nivou aplikacije (npr. status kolona na `users` tabeli), ne ovdje.
 */
final class PdoThrottleRepositoryLog implements ThrottleRepositoryInterface
{
    use ThresholdResolver;
    use ValidatesIdentifier;

    private readonly string $table;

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

    /** Maksimalna dužina IP stringa koju prihvatamo (IPv6 max je 45 karaktera). */
    private const MAX_IP_LENGTH = 45;

    /**
     * @param array{
     *     table?: string,
     *     window_minutes?: int,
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
        $this->table = $this->validateIdentifier($config['table'] ?? 'throttle', 'throttle table');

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

        $this->globalBanThreshold   = max(0, $config['global_ban_threshold'] ?? 0);
        $this->ipBanThreshold       = max(0, $config['ip_ban_threshold'] ?? 50);
        $this->userBanThreshold     = max(0, $config['user_ban_threshold'] ?? 0);
        $this->banRetryAfterSeconds = max(1, $config['ban_retry_after_seconds'] ?? 86400); // 24h default
    }

    public function check(?int $userId, string $ip): ThrottleStatus
    {
        if (! $this->isValidIp($ip)) {
            return ThrottleStatus::blocked(60, 'Nevažeći zahtjev.');
        }

        $windowStart = (new \DateTimeImmutable())
            ->sub(new \DateInterval("PT{$this->windowMinutes}M"))
            ->format('Y-m-d H:i:s.u');

        foreach ($this->scopes($userId, $ip) as [$type, $userScope, $ipScope, $thresholds, $banThreshold]) {
            $count = $this->count($windowStart, $userScope, $ipScope);

            if ($this->isBanThreshold($thresholds, $count, $banThreshold)) {
                return ThrottleStatus::blocked(
                    $this->banRetryAfterSeconds,
                    "Previše pokušaja ({$type}) - privremeno blokirano."
                );
            }

            $delay = $this->resolveDelaySeconds($thresholds, $count);

            if ($delay > 0) {
                return ThrottleStatus::blocked($delay, "Previše pokušaja ({$type}). Pokušajte kasnije.");
            }
        }

        return ThrottleStatus::allowed();
    }

    public function log(?int $userId, string $ip, bool $successful): void
    {
        if ($successful) {
            // Append-only log - uspješni pokušaji se ne upisuju (sliding window
            // ih "zaboravlja" prirodno; ovdje nema šta resetovati).
            return;
        }

        if (! $this->isValidIp($ip)) {
            return;
        }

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

    private function count(string $since, ?int $userId, ?string $ip): int
    {
        $conditions = ["type = 'login_failed'", 'created_at >= :since'];

        if ($userId !== null) {
            $conditions[] = 'user_id = :user_id';
        }

        if ($ip !== null) {
            $conditions[] = 'ip = :ip';
        }

        $where = implode(' AND ', $conditions);

        $stmt = $this->pdo->prepare("SELECT COUNT(*) FROM {$this->table} WHERE {$where}");
        $stmt->bindValue(':since', $since, \PDO::PARAM_STR);

        if ($userId !== null) {
            $stmt->bindValue(':user_id', $userId, \PDO::PARAM_INT);
        }

        if ($ip !== null) {
            $stmt->bindValue(':ip', $ip, \PDO::PARAM_STR);
        }

        $stmt->execute();

        $result = $stmt->fetchColumn();

        if (! is_numeric($result)) {
            throw new \UnexpectedValueException('COUNT(*) upit nije vratio numeričku vrijednost - neočekivano stanje.');
        }

        return (int) $result;
    }

    private function isValidIp(string $ip): bool
    {
        if ($ip === '' || strlen($ip) > self::MAX_IP_LENGTH) {
            return false;
        }

        return filter_var($ip, FILTER_VALIDATE_IP) !== false;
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
