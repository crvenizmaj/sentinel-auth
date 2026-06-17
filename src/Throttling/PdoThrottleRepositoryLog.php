<?php

declare(strict_types=1);

namespace CrveniZmaj\SentinelAuth\Throttling;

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
        $this->table         = $config['table'] ?? 'throttle';
        $this->windowMinutes = $config['window_minutes'] ?? 60;

        $this->globalThresholds = $config['global_thresholds'] ?? [
            500  => 60,
            1000 => 300,
        ];
        $this->ipThresholds = $config['ip_thresholds'] ?? [
            5  => 60,
            10 => 300,
            20 => 3600,
        ];
        $this->userThresholds = $config['user_thresholds'] ?? [
            5  => 60,
            10 => 900,
        ];

        $this->globalBanThreshold  = $config['global_ban_threshold'] ?? 0;
        $this->ipBanThreshold      = $config['ip_ban_threshold'] ?? 50;
        $this->userBanThreshold    = $config['user_ban_threshold'] ?? 0;
        $this->banRetryAfterSeconds = $config['ban_retry_after_seconds'] ?? 86400; // 24h
    }

    public function check(?int $userId, string $ip): ThrottleStatus
    {
        $windowStart = (new \DateTimeImmutable())
            ->sub(new \DateInterval("PT{$this->windowMinutes}M"))
            ->format('Y-m-d H:i:s.u');

        foreach ($this->scopes($userId, $ip) as [$type, $countFn, $thresholds, $banThreshold]) {
            $count = $countFn($windowStart);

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

        $stmt = $this->pdo->prepare(
            "INSERT INTO {$this->table} (type, user_id, ip, created_at)
             VALUES ('login_failed', :user_id, :ip, NOW(6))"
        );
        $stmt->execute([
            'user_id' => $userId,
            'ip'      => $ip,
        ]);
    }

    /**
     * @return list<array{0: string, 1: callable(string):int, 2: array<int,int>, 3: int}>
     */
    private function scopes(?int $userId, string $ip): array
    {
        $scopes = [
            ['global', fn (string $since): int => $this->count($since, null, null), $this->globalThresholds, $this->globalBanThreshold],
            ['ip', fn (string $since): int => $this->count($since, null, $ip), $this->ipThresholds, $this->ipBanThreshold],
        ];

        if ($userId !== null) {
            $scopes[] = ['user', fn (string $since): int => $this->count($since, $userId, null), $this->userThresholds, $this->userBanThreshold];
        }

        return $scopes;
    }

    private function count(string $since, ?int $userId, ?string $ip): int
    {
        $conditions = ["type = 'login_failed'", 'created_at >= :since'];
        $params     = ['since' => $since];

        if ($userId !== null) {
            $conditions[]      = 'user_id = :user_id';
            $params['user_id'] = $userId;
        }

        if ($ip !== null) {
            $conditions[] = 'ip = :ip';
            $params['ip'] = $ip;
        }

        $where = implode(' AND ', $conditions);

        $stmt = $this->pdo->prepare("SELECT COUNT(*) FROM {$this->table} WHERE {$where}");
        $stmt->execute($params);

        return (int) $stmt->fetchColumn();
    }
}
