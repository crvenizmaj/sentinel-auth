<?php

declare(strict_types=1);

namespace CrveniZmaj\SentinelAuth\Throttling;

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
        $this->table = $config['table'] ?? 'throttle';

        // Globalni nivo - štiti instancu od distribuiranog napada (mnogo IP-ova).
        $this->globalThresholds = $config['global_thresholds'] ?? [
            500  => 60,
            1000 => 300,
        ];
        // Per-IP nivo.
        $this->ipThresholds = $config['ip_thresholds'] ?? [
            5  => 60,
            10 => 300,
            20 => 3600,
        ];
        // Per-account nivo - obično blaže od IP (legitiman user može zaboraviti lozinku).
        $this->userThresholds = $config['user_thresholds'] ?? [
            5  => 60,
            10 => 900,
        ];

        $this->globalBanThreshold = $config['global_ban_threshold'] ?? 0; // 0 = nikad ban na global nivou
        $this->ipBanThreshold     = $config['ip_ban_threshold'] ?? 50;
        $this->userBanThreshold   = $config['user_ban_threshold'] ?? 0; // 0 = ne banuj account automatski
    }

    public function check(?int $userId, string $ip): ThrottleStatus
    {
        foreach ($this->scopes($userId, $ip) as [$type, $userScope, $ipScope, $thresholds, $banThreshold]) {
            $row = $this->findRow($type, $userScope, $ipScope);

            if ($row === null) {
                continue;
            }

            if ((int) $row['banned'] === 1) {
                return ThrottleStatus::blocked(0, "Zabranjen pristup ({$type}). Kontaktirajte podršku.");
            }

            $attempts = (int) $row['attempts'];

            $delay = $this->resolveDelaySeconds($thresholds, $attempts);

            if ($delay > 0 && $row['suspended_at'] !== null) {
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
        foreach ($this->scopes($userId, $ip) as [$type, $userScope, $ipScope, $thresholds, $banThreshold]) {
            $row = $this->findRow($type, $userScope, $ipScope);

            if ($successful) {
                if ($row !== null && ((int) $row['attempts'] !== 0 || (int) $row['suspended'] !== 0)) {
                    $this->resetRow((int) $row['id']);
                }

                continue;
            }

            $attempts = $row !== null ? (int) $row['attempts'] + 1 : 1;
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

        if ($userId !== null) {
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
        $params     = ['type' => $type];

        if ($userId === null) {
            $conditions[] = 'user_id IS NULL';
        } else {
            $conditions[]      = 'user_id = :user_id';
            $params['user_id'] = $userId;
        }

        if ($ip === null) {
            $conditions[] = 'ip IS NULL';
        } else {
            $conditions[] = 'ip = :ip';
            $params['ip'] = $ip;
        }

        $where = implode(' AND ', $conditions);

        $stmt = $this->pdo->prepare("SELECT * FROM {$this->table} WHERE {$where} LIMIT 1");
        $stmt->execute($params);

        $row = $stmt->fetch(\PDO::FETCH_ASSOC);

        return $row === false ? null : $row;
    }

    private function insertRow(string $type, ?int $userId, ?string $ip, int $attempts, int $suspended, int $banned): void
    {
        $stmt = $this->pdo->prepare(
            "INSERT INTO {$this->table}
                (user_id, type, ip, attempts, suspended, banned, last_attempt_at, suspended_at, created_at, updated_at)
             VALUES
                (:user_id, :type, :ip, :attempts, :suspended, :banned, NOW(), :suspended_at, NOW(), NOW())"
        );
        $stmt->execute([
            'user_id'      => $userId,
            'type'         => $type,
            'ip'           => $ip,
            'attempts'     => $attempts,
            'suspended'    => $suspended,
            'banned'       => $banned,
            'suspended_at' => $suspended === 1 ? (new \DateTimeImmutable())->format('Y-m-d H:i:s') : null,
        ]);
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
        $stmt->execute([
            'attempts'   => $attempts,
            'suspended'  => $suspended,
            'suspended2' => $suspended,
            'banned'     => $banned,
            'id'         => $id,
        ]);
    }

    private function resetRow(int $id): void
    {
        $stmt = $this->pdo->prepare(
            "UPDATE {$this->table}
             SET attempts = 0, suspended = 0, suspended_at = NULL, updated_at = NOW()
             WHERE id = :id"
        );
        $stmt->execute(['id' => $id]);
    }
}
