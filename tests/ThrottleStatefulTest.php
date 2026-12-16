<?php

declare(strict_types=1);

namespace CrveniZmaj\SentinelAuth\Tests;

use CrveniZmaj\SentinelAuth\Exceptions\AuthenticationException;
use CrveniZmaj\SentinelAuth\Exceptions\ThrottlingException;
use CrveniZmaj\SentinelAuth\Sentinel;
use CrveniZmaj\SentinelAuth\Throttling\PdoThrottleRepositoryStateful;

/**
 * Testna tabela je šema postojeće `throttle` tabele za koju je pisana stateful
 * strategija, sa stranim ključem user_id -> users ON DELETE SET NULL.
 */
final class ThrottleStatefulTest extends DatabaseTestCase
{
    private const TABLE = 'sa_test_throttle_stateful';

    protected const EXTRA_TABLES = [self::TABLE];

    protected function setUp(): void
    {
        parent::setUp();

        $this->pdo->exec('CREATE TABLE ' . self::TABLE . ' (
            `id` INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
            `user_id` INT UNSIGNED DEFAULT NULL,
            `type` VARCHAR(32) NOT NULL,
            `ip` VARCHAR(46) DEFAULT NULL,
            `attempts` INT UNSIGNED NOT NULL DEFAULT \'0\',
            `suspended` TINYINT(1) NOT NULL DEFAULT \'0\',
            `banned` TINYINT(1) NOT NULL DEFAULT \'0\',
            `last_attempt_at` TIMESTAMP NULL DEFAULT NULL,
            `suspended_at` TIMESTAMP NULL DEFAULT NULL,
            `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
            `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
            KEY `throttle_user_id_index` (`user_id`),
            KEY `idx_thr_ip` (`ip`),
            KEY `idx_thr_type` (`type`),
            KEY `idx_thr_attempts` (`attempts`),
            KEY `idx_thr_last_attempt` (`last_attempt_at`),
            FOREIGN KEY (`user_id`) REFERENCES ' . self::TABLES['users'] . ' (`id`) ON DELETE SET NULL
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci');

        // Korisnički redovi moraju pokazivati na postojeće korisnike (strani ključ).
        $this->pdo->exec('INSERT INTO ' . self::TABLES['users'] . " (id, email, password) VALUES
            (1, 'k1@example.com', ''), (2, 'k2@example.com', ''), (3, 'k3@example.com', '')");
    }

    public function testKorisnikJeBlokiranTekNakonPetogPromasaja(): void
    {
        $throttle = $this->userOnly();

        $this->fail_($throttle, 1, 4);
        self::assertTrue($throttle->check(1, self::IP)->allowed);

        $this->fail_($throttle, 1, 1);
        $status = $throttle->check(1, self::IP);

        self::assertFalse($status->allowed);
        self::assertGreaterThan(50, $status->retryAfterSeconds);
        self::assertLessThanOrEqual(60, $status->retryAfterSeconds);
        self::assertSame(1, $this->countStateful('suspended_at IS NOT NULL'), 'suspended_at je upisan');
    }

    public function testSvakiPromasajNakonPragaPonovoBlokira(): void
    {
        $throttle = $this->userOnly();

        $this->fail_($throttle, 1, 5);
        $this->age(61);
        self::assertTrue($throttle->check(1, self::IP)->allowed, 'čekanje od 60 s je isteklo');

        $this->fail_($throttle, 1, 1);
        $status = $throttle->check(1, self::IP);

        self::assertFalse($status->allowed, 'šesti promašaj ponovo blokira');
        self::assertGreaterThan(50, $status->retryAfterSeconds);
    }

    public function testBlokadaNeIsticeNakonPrveSuspenzije(): void
    {
        $throttle = $this->userOnly();

        $this->fail_($throttle, 1, 10);
        $this->age(1000);
        self::assertTrue($throttle->check(1, self::IP)->allowed, 'čekanje od 900 s je isteklo');

        // Ranije se čekanje računalo od prve suspenzije (peti promašaj), pa
        // nakon 900 s od nje promašaji više nisu blokirali.
        $this->fail_($throttle, 1, 1);
        $status = $throttle->check(1, self::IP);

        self::assertFalse($status->allowed);
        self::assertGreaterThan(800, $status->retryAfterSeconds);
        self::assertLessThanOrEqual(900, $status->retryAfterSeconds);
    }

    public function testCekanjeSeRacunaOdPosljednjegPromasaja(): void
    {
        $throttle = $this->userOnly();

        $this->fail_($throttle, 1, 5);
        $this->age(30);

        $status = $throttle->check(1, self::IP);

        self::assertFalse($status->allowed);
        self::assertLessThanOrEqual(31, $status->retryAfterSeconds);
    }

    public function testUspjehPonistavaSamoKorisnickiBrojac(): void
    {
        $throttle = $this->withDefaults();

        $this->fail_($throttle, 1, 2);
        $this->fail_($throttle, 2, 2);

        // Ranije je ovo resetovalo i brojač adrese, pa je napadač prijavom na
        // vlastiti nalog mogao neograničeno pogađati tuđe lozinke.
        $throttle->log(1, self::IP, true);
        self::assertSame(0, $this->countStateful("type = 'user' AND user_id = 1 AND attempts > 0"));
        self::assertSame(1, $this->countStateful("type = 'user' AND user_id = 2 AND attempts = 2"));

        $this->fail_($throttle, 3, 1);

        self::assertFalse($throttle->check(null, self::IP)->allowed, 'peti promašaj sa adrese');
    }

    public function testBrojacAdreseIsticeNakonMirovanja(): void
    {
        $throttle = $this->withDefaults();

        $this->fail_($throttle, null, 5);
        self::assertFalse($throttle->check(null, self::IP)->allowed);

        // 60 s čekanja + 50 min: prozor od 60 min mirovanja još traje.
        $this->age(60 + 3000);
        self::assertTrue($throttle->check(null, self::IP)->allowed);
        $this->fail_($throttle, null, 1);
        self::assertFalse($throttle->check(null, self::IP)->allowed, 'šesti promašaj se nadovezuje');

        $this->age(60 + 3600);
        self::assertTrue($throttle->check(null, self::IP)->allowed);
        $this->fail_($throttle, null, 1);
        self::assertTrue($throttle->check(null, self::IP)->allowed, 'brojač je krenuo od nule');
        self::assertSame(1, $this->countStateful("type = 'ip' AND attempts = 1"));
    }

    public function testBanNeIsticeIUpucujeNaAdministratora(): void
    {
        $throttle = new PdoThrottleRepositoryStateful($this->pdo, [
            'table'            => self::TABLE,
            'ip_ban_threshold' => 3,
        ]);

        $this->fail_($throttle, null, 3);
        $this->age(30 * 86400);

        $status = $throttle->check(7, self::IP);

        self::assertFalse($status->allowed);
        self::assertStringContainsString('Obratite se administratoru', (string) $status->reason);
        self::assertTrue($throttle->check(7, self::OTHER_IP)->allowed, 'druga adresa nije pogođena');
    }

    public function testPrijavaKrozSentinelSaStatefulKonfiguracijom(): void
    {
        $sentinel = $this->sentinel([
            'tables'            => array_merge(self::TABLES, ['throttle' => self::TABLE]),
            'has_email_ci'      => false,
            'throttle_strategy' => 'stateful',
        ]);
        $user = $this->createUser($sentinel, 'pero@example.com');

        for ($i = 0; $i < 5; $i++) {
            $this->assertLoginFails($sentinel, 'pogresna', AuthenticationException::class);
        }

        // Blokiran je i sa ispravnom lozinkom.
        $this->assertLoginFails($sentinel, self::PASSWORD, ThrottlingException::class);

        $this->age(61);
        $result = $sentinel->authenticate(['email' => 'pero@example.com', 'password' => self::PASSWORD], self::IP);

        self::assertSame($user->getUserId(), $result['user']->getUserId());
        self::assertSame(0, $this->countStateful("type = 'user' AND attempts > 0"), 'korisnički brojač je resetovan');
        self::assertSame(1, $this->countStateful("type = 'ip' AND attempts = 5"), 'brojač adrese ostaje');
    }

    /**
     * @param class-string<\Throwable> $expected
     */
    private function assertLoginFails(Sentinel $sentinel, string $password, string $expected): void
    {
        try {
            $sentinel->authenticate(['email' => 'pero@example.com', 'password' => $password], self::IP);
            self::fail('prijava je morala biti odbijena');
        } catch (AuthenticationException $e) {
            self::assertSame($expected, $e::class);
        }
    }

    /**
     * Istovremeni promašaji (paralelni zahtjevi napadača) moraju se svi
     * izbrojati; ranije su čitali isti brojač i upisivali istu vrijednost.
     */
    public function testIstovremeniPromasajiSeSviBroje(): void
    {
        if (! function_exists('pcntl_fork')) {
            self::markTestSkipped('Ekstenzija pcntl nije dostupna.');
        }

        $children = 20;

        // Prvi promašaj pravi redove, da se procesi takmiče oko UPDATE-a.
        $this->withDefaults()->log(null, self::IP, false);

        $start = microtime(true) + 1.0;
        $pids  = [];

        for ($i = 0; $i < $children; $i++) {
            $pid = pcntl_fork();

            if ($pid === -1) {
                self::fail('pcntl_fork() nije uspio');
            }

            if ($pid === 0) {
                // Greška u djetetu se vidi kao manjak promašaja u provjeri ispod.
                try {
                    $pdo = new \PDO(
                        (string) getenv('SENTINEL_TEST_DSN'),
                        (string) getenv('SENTINEL_TEST_USER'),
                        (string) getenv('SENTINEL_TEST_PASSWORD'),
                        [\PDO::ATTR_ERRMODE => \PDO::ERRMODE_EXCEPTION],
                    );
                    $throttle = new PdoThrottleRepositoryStateful($pdo, ['table' => self::TABLE]);

                    time_sleep_until($start);
                    $throttle->log(null, self::IP, false);
                } catch (\Throwable) {
                }

                // Bez destruktora i shutdown funkcija naslijeđenih od PHPUnit procesa.
                posix_kill(posix_getpid(), SIGKILL);
            }

            $pids[] = $pid;
        }

        foreach ($pids as $pid) {
            pcntl_waitpid($pid, $status);
        }

        $attempts = (int) $this->pdo->query(
            'SELECT SUM(attempts) FROM ' . self::TABLE . " WHERE type = 'ip'"
        )->fetchColumn();

        self::assertSame($children + 1, $attempts);
    }

    public function testIpv6AdreseIzIsteMrezeDijeleIpNivo(): void
    {
        $throttle = $this->withDefaults();

        // Podrazumijevani IP prag stateful strategije je 5 promašaja.
        for ($i = 1; $i <= 5; $i++) {
            $throttle->log(null, '2001:db8:1:2::' . dechex($i), false);
        }

        self::assertFalse($throttle->check(null, '2001:db8:1:2::ffff')->allowed);
        self::assertTrue($throttle->check(null, '2001:db8:1:3::1')->allowed, 'druga /64 mreža');
        self::assertSame(1, $this->countStateful("type = 'ip' AND ip = '2001:db8:1:2::/64' AND attempts = 5"));
    }

    private function withDefaults(): PdoThrottleRepositoryStateful
    {
        return new PdoThrottleRepositoryStateful($this->pdo, ['table' => self::TABLE]);
    }

    private function userOnly(): PdoThrottleRepositoryStateful
    {
        // IP i globalni pragovi su van dometa, da test gleda samo korisnički nivo.
        return new PdoThrottleRepositoryStateful($this->pdo, [
            'table'            => self::TABLE,
            'ip_thresholds'    => [1000 => 60],
            'ip_ban_threshold' => 0,
        ]);
    }

    private function fail_(PdoThrottleRepositoryStateful $throttle, ?int $userId, int $times): void
    {
        for ($i = 0; $i < $times; $i++) {
            $throttle->log($userId, self::IP, false);
        }
    }

    private function countStateful(string $where): int
    {
        return (int) $this->pdo->query('SELECT COUNT(*) FROM ' . self::TABLE . " WHERE {$where}")->fetchColumn();
    }

    /** Simulira protok vremena: pomjera sva vremena pokušaja unazad. */
    private function age(int $seconds): void
    {
        $this->pdo->exec(
            'UPDATE ' . self::TABLE . " SET
                last_attempt_at = last_attempt_at - INTERVAL {$seconds} SECOND,
                suspended_at = suspended_at - INTERVAL {$seconds} SECOND"
        );
    }
}
