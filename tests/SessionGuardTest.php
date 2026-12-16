<?php

declare(strict_types=1);

namespace CrveniZmaj\SentinelAuth\Tests;

use CrveniZmaj\SentinelAuth\SentinelBootstrapper;
use CrveniZmaj\SentinelAuth\SessionGuard;
use CrveniZmaj\SentinelAuth\Sessions\SessionInterface;

final class SessionGuardTest extends DatabaseTestCase
{
    private const EMAIL  = 'pero@example.com';
    private const COOKIE = 'sa_test_remember';

    private SessionInterface $session;

    protected function setUp(): void
    {
        parent::setUp();

        unset($_COOKIE[self::COOKIE]);

        $this->session = new class implements SessionInterface {
            /** @var array<string,string> */
            public array $data = [];

            public int $regenerations = 0;

            public function regenerate(): void
            {
                $this->regenerations++;
            }

            public function get(string $key): ?string
            {
                return $this->data[$key] ?? null;
            }

            public function put(string $key, string $value): void
            {
                $this->data[$key] = $value;
            }

            public function forget(string $key): void
            {
                unset($this->data[$key]);
            }
        };
    }

    protected function tearDown(): void
    {
        unset($_COOKIE[self::COOKIE]);

        parent::tearDown();
    }

    public function testPrijavaSeCuvaUSesijiIVaziZaSljedeciZahtjev(): void
    {
        $guard = $this->guard();
        $user  = $this->createUser($guard->getSentinel(), self::EMAIL);

        self::assertNull($guard->check());

        $loggedIn = $this->guard()->authenticate($this->credentials(), self::IP);

        self::assertSame($user->getUserId(), $loggedIn->getUserId());
        self::assertNotNull($this->session->get('persistence_code'));
        self::assertSame(1, $this->session->regenerations, 'prijava mijenja ID sesije');

        // Novi guard nad istom sesijom predstavlja sljedeći HTTP zahtjev.
        self::assertSame($user->getUserId(), $this->guard()->check()?->getUserId());
        self::assertSame(1, $this->session->regenerations, 'obična provjera ne mijenja ID');
    }

    public function testOdjavaBriseKodIzSesijeIBaze(): void
    {
        $guard = $this->guard();
        $this->createUser($guard->getSentinel(), self::EMAIL);
        $guard->authenticate($this->credentials(), self::IP);

        $guard->logout();

        self::assertNull($guard->check());
        self::assertNull($this->session->get('persistence_code'));
        self::assertSame(0, $this->countRows('persistences'));
        self::assertNull($this->guard()->check());
    }

    public function testKolacicVracaPrijavuKadaSesijaIstekne(): void
    {
        $guard = $this->guard();
        $user  = $this->createUser($guard->getSentinel(), self::EMAIL);
        $guard->authenticate($this->credentials(), self::IP, true);

        $code = (string) $this->session->get('persistence_code');

        // Sesija je istekla, ali pregledač i dalje šalje kolačić.
        $this->session->forget('persistence_code');
        $_COOKIE[self::COOKIE] = $code;
        $this->session->regenerations = 0;

        self::assertSame($user->getUserId(), $this->guard()->check()?->getUserId());
        self::assertSame($code, $this->session->get('persistence_code'));
        self::assertSame(1, $this->session->regenerations, 'prijava iz kolačića mijenja ID sesije');
    }

    public function testPrijavaBezZapamtiMeBriseStariKolacic(): void
    {
        $guard = $this->guard();
        $this->createUser($guard->getSentinel(), self::EMAIL);
        $other = $this->createUser($guard->getSentinel(), 'mara@example.com');

        // Na istom pregledaču je ranije bila prijava "zapamti me" drugog korisnika.
        $oldCode = $guard->getSentinel()->authenticate(
            ['email' => 'mara@example.com', 'password' => self::PASSWORD],
            self::IP,
        )['persistence_code'];
        $_COOKIE[self::COOKIE] = $oldCode;

        $this->guard()->authenticate($this->credentials(), self::IP, false);

        self::assertArrayNotHasKey(self::COOKIE, $_COOKIE);

        // Sesija istekne: pregledač više ne prijavljuje vlasnika starog kolačića.
        $this->session->forget('persistence_code');

        self::assertNotSame($other->getUserId(), $this->guard()->check()?->getUserId());
        self::assertNull($this->guard()->check());
    }

    public function testOpozvanKodSeOdbijaIBriseIzSesije(): void
    {
        $guard = $this->guard();
        $user  = $this->createUser($guard->getSentinel(), self::EMAIL);
        $guard->authenticate($this->credentials(), self::IP);

        // Odjava sa svih uređaja sa drugog mjesta (npr. reset lozinke).
        $guard->getSentinel()->logout($user, null, true);

        self::assertNull($this->guard()->check());
        self::assertNull($this->session->get('persistence_code'));
    }

    private function guard(): SessionGuard
    {
        return SentinelBootstrapper::createGuard($this->config([
            'session' => $this->session,
            'guard'   => ['remember_cookie' => self::COOKIE, 'secure_cookie' => false],
        ]));
    }

    /**
     * @return array{email: string, password: string}
     */
    private function credentials(): array
    {
        return ['email' => self::EMAIL, 'password' => self::PASSWORD];
    }
}
