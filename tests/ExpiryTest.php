<?php

declare(strict_types=1);

namespace CrveniZmaj\SentinelAuth\Tests;

use CrveniZmaj\SentinelAuth\Events\SimpleDispatcher;
use CrveniZmaj\SentinelAuth\Persistences\PdoPersistenceRepository;
use CrveniZmaj\SentinelAuth\Users\UserInterface;

final class ExpiryTest extends DatabaseTestCase
{
    public function testPersistenceKodIsticeNakonRoka(): void
    {
        $sentinel = $this->sentinel(['persistences' => ['expires_minutes' => 60]]);
        $this->createUser($sentinel, 'pero@example.com');

        $code = $sentinel->authenticate(['email' => 'pero@example.com', 'password' => self::PASSWORD], self::IP)['persistence_code'];

        $this->age('persistences', 3500);
        self::assertNotNull($sentinel->check($code), 'kod važi unutar roka');

        $this->age('persistences', 101);
        self::assertNull($sentinel->check($code), 'kod je istekao');
    }

    public function testRemoveExpiredBriseSamoIstekleKodove(): void
    {
        $sentinel = $this->sentinel();
        $this->createUser($sentinel, 'pero@example.com');
        $credentials = ['email' => 'pero@example.com', 'password' => self::PASSWORD];

        $sentinel->authenticate($credentials, self::IP);
        $this->age('persistences', 31 * 86400);
        $fresh = $sentinel->authenticate($credentials, self::IP)['persistence_code'];

        $persistences = new PdoPersistenceRepository($this->pdo, ['table' => self::TABLES['persistences']]);

        self::assertSame(1, $persistences->removeExpired());
        self::assertSame(1, $this->countRows('persistences'));
        self::assertNotNull($persistences->check($fresh));
    }

    public function testResetKodVaziSatVremena(): void
    {
        $sentinel = $this->sentinel();
        $user     = $this->createUser($sentinel, 'pero@example.com');

        $code = $sentinel->requestPasswordReset($user);
        $this->age('reminders', 3500);
        self::assertTrue($sentinel->resetPassword($user->getUserId(), $code, 'nova-lozinka'));

        // Ranije se rok računao PHP satom, a created_at upisivala baza; kada
        // su u različitim vremenskim zonama, kod je važio pogrešno dugo.
        $code = $sentinel->requestPasswordReset($user);
        $this->age('reminders', 3601);
        self::assertFalse($sentinel->resetPassword($user->getUserId(), $code, 'treca-lozinka'));
    }

    public function testOdbijenaLozinkaNeTrosiResetKod(): void
    {
        $sentinel = $this->sentinel();
        $user     = $this->createUser($sentinel, 'pero@example.com');
        $code     = $sentinel->requestPasswordReset($user);

        try {
            $sentinel->resetPassword($user->getUserId(), $code, '');
            self::fail('prazna lozinka mora biti odbijena');
        } catch (\InvalidArgumentException) {
        }

        self::assertTrue($sentinel->resetPassword($user->getUserId(), $code, 'nova-lozinka'), 'kod je i dalje važeći');
        self::assertFalse($sentinel->resetPassword($user->getUserId(), $code, 'treca-lozinka'), 'kod se troši jednom');
    }

    public function testNoviResetKodPonistavaStari(): void
    {
        $sentinel = $this->sentinel();
        $user     = $this->createUser($sentinel, 'pero@example.com');

        $old = $sentinel->requestPasswordReset($user);
        $new = $sentinel->requestPasswordReset($user);

        self::assertFalse($sentinel->resetPassword($user->getUserId(), $old, 'nova-lozinka'));
        self::assertTrue($sentinel->resetPassword($user->getUserId(), $new, 'nova-lozinka'));
    }

    public function testDogadjajiNoseKorisnika(): void
    {
        $dispatcher = new SimpleDispatcher();
        $received   = [];

        foreach (['sentinel.activated', 'sentinel.password.reset'] as $event) {
            $dispatcher->listen($event, static function (array $payload) use ($event, &$received): void {
                $received[$event] = $payload[0];
            });
        }

        $sentinel = $this->sentinel(['dispatcher' => $dispatcher]);
        $result   = $sentinel->register(['email' => 'pero@example.com', 'password' => self::PASSWORD]);
        $user     = $result['user'];

        $sentinel->activate($user->getUserId(), (string) $result['activation_code']);
        $sentinel->resetPassword($user->getUserId(), $sentinel->requestPasswordReset($user), 'nova-lozinka');

        self::assertInstanceOf(UserInterface::class, $received['sentinel.activated'] ?? null);
        self::assertInstanceOf(UserInterface::class, $received['sentinel.password.reset'] ?? null);
    }

    public function testBazaCuvaSamoHashResetIAktivacionogKoda(): void
    {
        $sentinel = $this->sentinel();
        $result   = $sentinel->register(['email' => 'pero@example.com', 'password' => self::PASSWORD]);
        $user     = $result['user'];
        $reset    = $sentinel->requestPasswordReset($user);

        foreach (['activations' => (string) $result['activation_code'], 'reminders' => $reset] as $table => $code) {
            $stored = $this->pdo->query('SELECT code FROM ' . self::TABLES[$table])->fetchColumn();

            self::assertSame(hash('sha256', $code), $stored, "{$table}: u bazi je hash");
        }

        // Ni hash iz baze ne prolazi kao kod.
        self::assertFalse($sentinel->resetPassword($user->getUserId(), hash('sha256', $reset), 'nova-lozinka'));
        self::assertTrue($sentinel->activate($user->getUserId(), (string) $result['activation_code']));
        self::assertTrue($sentinel->resetPassword($user->getUserId(), $reset, 'nova-lozinka'));
    }

    public function testAktivacioniKodVaziDan(): void
    {
        $sentinel = $this->sentinel();
        $result   = $sentinel->register(['email' => 'pero@example.com', 'password' => self::PASSWORD]);

        $this->age('activations', 86400 + 1);

        self::assertFalse($sentinel->activate($result['user']->getUserId(), (string) $result['activation_code']));
    }

    /** Simulira protok vremena: pomjera created_at svih redova tabele unazad. */
    private function age(string $table, int $seconds): void
    {
        $this->pdo->exec(
            'UPDATE ' . self::TABLES[$table] . " SET created_at = created_at - INTERVAL {$seconds} SECOND"
        );
    }
}
