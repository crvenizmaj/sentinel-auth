<?php

declare(strict_types=1);

namespace CrveniZmaj\SentinelAuth\Tests;

use CrveniZmaj\SentinelAuth\Throttling\PdoThrottleRepositoryLog;

final class ThrottleLogTest extends DatabaseTestCase
{
    private PdoThrottleRepositoryLog $throttle;

    protected function setUp(): void
    {
        parent::setUp();

        $this->throttle = new PdoThrottleRepositoryLog($this->pdo, ['table' => self::TABLES['throttle']]);
    }

    public function testKorisnikJeBlokiranTekNakonPetogPromasaja(): void
    {
        $this->fail_(1, self::IP, 4);
        self::assertTrue($this->throttle->check(1, self::IP)->allowed);

        $this->fail_(1, self::IP, 1);
        $status = $this->throttle->check(1, self::IP);

        self::assertFalse($status->allowed);
        self::assertGreaterThan(50, $status->retryAfterSeconds);
        self::assertLessThanOrEqual(60, $status->retryAfterSeconds);
    }

    public function testBlokadaKorisnikaNeBlokiraOstaleSaIsteAdrese(): void
    {
        $this->fail_(1, self::IP, 5);

        self::assertFalse($this->throttle->check(1, self::IP)->allowed);
        self::assertTrue($this->throttle->check(2, self::IP)->allowed, 'drugi korisnik sa iste adrese');
        self::assertTrue($this->throttle->check(null, self::IP)->allowed, 'adresa prije pronalaska korisnika');
    }

    public function testCekanjeSeRacunaOdPosljednjegPromasaja(): void
    {
        $this->fail_(1, self::IP, 5);

        $this->ageAttempts(30);
        $status = $this->throttle->check(1, self::IP);
        self::assertFalse($status->allowed);
        // 31, a ne 30: ako je created_at bez decimala (TIMESTAMP/DATETIME),
        // MySQL zaokružuje NOW(6), pa upisano vrijeme može biti sekundu ispred.
        self::assertLessThanOrEqual(31, $status->retryAfterSeconds);

        $this->ageAttempts(31);
        self::assertTrue($this->throttle->check(1, self::IP)->allowed, 'nakon 61 s korisnik smije ponovo');
    }

    public function testDesetiPromasajDajeDuzeCekanje(): void
    {
        $this->fail_(1, self::IP, 10);

        $status = $this->throttle->check(1, self::IP);

        self::assertFalse($status->allowed);
        self::assertGreaterThan(800, $status->retryAfterSeconds);
        self::assertLessThanOrEqual(900, $status->retryAfterSeconds);
    }

    public function testUspjesnaPrijavaBrisePromasajeSamoTogKorisnika(): void
    {
        $this->fail_(1, self::IP, 5);
        $this->fail_(2, self::IP, 2);
        $this->fail_(null, self::IP, 1);

        $this->throttle->log(1, self::IP, true);

        self::assertTrue($this->throttle->check(1, self::IP)->allowed);
        self::assertSame(0, $this->countRows('throttle', 'user_id = 1'));
        self::assertSame(2, $this->countRows('throttle', 'user_id = 2'));
        self::assertSame(1, $this->countRows('throttle', 'user_id IS NULL'));
    }

    public function testAdresaJeBlokiranaNaDvadesetPromasaja(): void
    {
        // Promašaji raspoređeni na više korisnika i nepostojeće emailove,
        // tako da nijedan korisnik ne dosegne vlastiti prag.
        foreach ([1, 2, 3, 4] as $userId) {
            $this->fail_($userId, self::IP, 4);
        }
        $this->fail_(null, self::IP, 3);

        self::assertTrue($this->throttle->check(null, self::IP)->allowed, '19 promašaja');

        $this->fail_(null, self::IP, 1);
        $status = $this->throttle->check(null, self::IP);

        self::assertFalse($status->allowed, '20 promašaja');
        self::assertGreaterThan(290, $status->retryAfterSeconds);
        self::assertFalse($this->throttle->check(9, self::IP)->allowed, 'važi za sve sa te adrese');
        self::assertTrue($this->throttle->check(9, self::OTHER_IP)->allowed, 'druga adresa nije pogođena');
    }

    public function testPromasajiVanProzoraSeNeBroje(): void
    {
        $this->fail_(1, self::IP, 10);
        $this->ageAttempts(3601);

        self::assertTrue($this->throttle->check(1, self::IP)->allowed);
    }

    public function testAdresaSaPodrazumijevanimPragovimaDobijaBan(): void
    {
        // 20 brzih promašaja, pa po jedan čim istekne čekanje od 5 min.
        $this->fail_(null, self::IP, 20);

        for ($i = 0; $i < 10; $i++) {
            self::assertFalse($this->throttle->check(null, self::IP)->allowed);
            $this->ageAttempts(301);
            self::assertTrue($this->throttle->check(null, self::IP)->allowed, 'čekanje od 5 min je isteklo');
            $this->fail_(null, self::IP, 1);
        }

        // Ranije je sljedeći nivo (40) bio nedostižan, jer u prozoru od 60 min
        // stane najviše ~32 promašaja, a ban (100) pogotovo.
        $status = $this->throttle->check(null, self::IP);
        self::assertFalse($status->allowed);
        self::assertGreaterThan(86000, $status->retryAfterSeconds, '30. promašaj donosi ban od 24 h');
    }

    public function testBanTrajeDuzeOdProzora(): void
    {
        $throttle = new PdoThrottleRepositoryLog($this->pdo, [
            'table'                   => self::TABLES['throttle'],
            'ip_ban_threshold'        => 3,
            'ban_retry_after_seconds' => 7200,
        ]);

        for ($i = 0; $i < 3; $i++) {
            $throttle->log(null, self::IP, false);
        }

        $status = $throttle->check(null, self::IP);
        self::assertFalse($status->allowed);
        self::assertStringEndsWith('2 h.', (string) $status->reason);

        // Ranije je blokada nestajala čim promašaji ispadnu iz prozora od 60 min.
        $this->ageAttempts(3700);
        $status = $throttle->check(null, self::IP);
        self::assertFalse($status->allowed, 'ban važi i nakon isteka prozora');
        self::assertGreaterThan(3400, $status->retryAfterSeconds);
        self::assertLessThanOrEqual(3501, $status->retryAfterSeconds);
        self::assertTrue($throttle->check(null, self::OTHER_IP)->allowed, 'druga adresa nije pogođena');

        $this->ageAttempts(3501);
        self::assertTrue($throttle->check(null, self::IP)->allowed, 'nakon 2 h ban je istekao');
    }

    public function testRemoveExpiredBriseSamoRedoveVanProzora(): void
    {
        $throttle = new PdoThrottleRepositoryLog($this->pdo, [
            'table'                   => self::TABLES['throttle'],
            'ip_ban_threshold'        => 3,
            'ban_retry_after_seconds' => 7200,
        ]);

        for ($i = 0; $i < 3; $i++) {
            $throttle->log(null, self::IP, false);   // 3 promašaja + ban red
        }

        $this->ageAttempts(3700);                    // promašaji van prozora, ban još traje
        $throttle->log(1, self::OTHER_IP, false);

        self::assertSame(3, $throttle->removeExpired());
        self::assertSame(1, $this->countRows('throttle', "type = 'ban'"));
        self::assertSame(1, $this->countRows('throttle', "type = 'login_failed'"));
        self::assertFalse($throttle->check(null, self::IP)->allowed, 'ban i dalje važi');
    }

    public function testPorukaJeIstaZaKorisnikaIAdresu(): void
    {
        $this->fail_(1, self::IP, 5);
        $userReason = (string) $this->throttle->check(1, self::IP)->reason;

        $this->fail_(null, self::OTHER_IP, 20);
        $ipReason = (string) $this->throttle->check(null, self::OTHER_IP)->reason;

        self::assertStringStartsWith('Previše neuspješnih pokušaja prijave.', $userReason);
        self::assertStringStartsWith('Previše neuspješnih pokušaja prijave.', $ipReason);
        self::assertStringNotContainsString('user', $userReason);
        self::assertStringNotContainsString('ip', strtolower($ipReason));
    }

    public function testNevazecaAdresaJeOdbijenaINeUpisujeSe(): void
    {
        self::assertFalse($this->throttle->check(null, 'nije-ip')->allowed);

        $this->throttle->log(null, 'nije-ip', false);

        self::assertSame(0, $this->countRows('throttle'));
    }

    public function testIpv6AdreseIzIsteMrezeDijeleIpNivo(): void
    {
        // Napadač mijenja adresu unutar svoje /64 mreže pri svakom pokušaju.
        for ($i = 1; $i <= 20; $i++) {
            $this->throttle->log(null, '2001:db8:1:2::' . dechex($i), false);
        }

        self::assertFalse($this->throttle->check(null, '2001:db8:1:2:ffff:ffff:ffff:ffff')->allowed);
        self::assertTrue($this->throttle->check(null, '2001:db8:1:3::1')->allowed, 'druga /64 mreža');
        self::assertSame(20, $this->countRows('throttle', "ip = '2001:db8:1:2::/64'"));
    }

    public function testIpv4MappedAdresaSeBrojiKaoIpv4(): void
    {
        $this->fail_(null, '::ffff:' . self::IP, 20);

        self::assertFalse($this->throttle->check(null, self::IP)->allowed);
    }

    public function testIpv6PrefiksSeMozePodesiti(): void
    {
        $throttle = new PdoThrottleRepositoryLog($this->pdo, [
            'table'       => self::TABLES['throttle'],
            'ipv6_prefix' => 128,
        ]);

        for ($i = 1; $i <= 20; $i++) {
            $throttle->log(null, '2001:db8:1:2::' . dechex($i), false);
        }

        self::assertTrue($throttle->check(null, '2001:db8:1:2::ffff')->allowed, 'svaka adresa posebno');
        self::assertTrue($throttle->check(null, '2001:db8:1:2::1')->allowed, '1 promašaj');
    }

    public function testNeispravanIpv6PrefiksSeOdbija(): void
    {
        $this->expectException(\InvalidArgumentException::class);

        new PdoThrottleRepositoryLog($this->pdo, ['table' => self::TABLES['throttle'], 'ipv6_prefix' => 0]);
    }

    private function fail_(?int $userId, string $ip, int $times): void
    {
        for ($i = 0; $i < $times; $i++) {
            $this->throttle->log($userId, $ip, false);
        }
    }
}
