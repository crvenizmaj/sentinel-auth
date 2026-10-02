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
        // 31, a ne 30: MySQL zaokružuje NOW(6) pri upisu u TIMESTAMP kolonu,
        // pa upisano vrijeme može biti do sekundu ispred stvarnog.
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

    private function fail_(?int $userId, string $ip, int $times): void
    {
        for ($i = 0; $i < $times; $i++) {
            $this->throttle->log($userId, $ip, false);
        }
    }
}
