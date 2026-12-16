<?php

declare(strict_types=1);

namespace CrveniZmaj\SentinelAuth\Tests;

use CrveniZmaj\SentinelAuth\Sessions\MemcachedSession;
use PHPUnit\Framework\TestCase;

/**
 * Radi nad lokalnim Memcached serverom (127.0.0.1:11211); ako nije dostupan,
 * testovi se preskaču. Ključevi imaju nasumičan prefiks i brišu se na kraju.
 */
final class MemcachedSessionTest extends TestCase
{
    private const COOKIE = 'sa_test_session';

    private \Memcached $memcached;
    private string $prefix;

    protected function setUp(): void
    {
        if (! class_exists(\Memcached::class)) {
            self::markTestSkipped('Ekstenzija memcached nije instalirana.');
        }

        $this->memcached = new \Memcached();
        $this->memcached->addServer('127.0.0.1', 11211);

        if ($this->memcached->getVersion() === false) {
            self::markTestSkipped('Memcached server nije dostupan na 127.0.0.1:11211.');
        }

        $this->prefix = 'sa_test_' . bin2hex(random_bytes(4)) . ':';
        unset($_COOKIE[self::COOKIE]);
    }

    protected function tearDown(): void
    {
        if (isset($this->memcached, $this->prefix)) {
            foreach ($this->memcached->getAllKeys() ?: [] as $key) {
                if (str_starts_with((string) $key, $this->prefix)) {
                    $this->memcached->delete((string) $key);
                }
            }
        }

        unset($_COOKIE[self::COOKIE]);
    }

    public function testPodmetnutiNepostojeciIdSeNeKoristi(): void
    {
        // Napadač je žrtvi podmetnuo vlastiti ID sesije, koji ne postoji na serveru.
        $fixed                 = str_repeat('a', 64);
        $_COOKIE[self::COOKIE] = $fixed;

        $session = $this->session();
        $session->put('korpa', '3');

        $newId = $_COOKIE[self::COOKIE];
        self::assertNotSame($fixed, $newId);
        self::assertFalse($this->memcached->get($this->prefix . $fixed));
        self::assertSame(['korpa' => '3'], $this->memcached->get($this->prefix . $newId));
        self::assertSame('3', $this->session()->get('korpa'), 'sljedeća instanca vidi novi ID');
    }

    public function testRegenerateMijenjaIdIZadrzavaPodatke(): void
    {
        $this->session()->put('korpa', '3');
        $oldId = $_COOKIE[self::COOKIE];

        $session = $this->session();
        $session->regenerate();

        $newId = $_COOKIE[self::COOKIE];
        self::assertNotSame($oldId, $newId);
        self::assertFalse($this->memcached->get($this->prefix . $oldId), 'stari ključ je obrisan');
        self::assertSame(['korpa' => '3'], $this->memcached->get($this->prefix . $newId));
        self::assertSame('3', $session->get('korpa'));
        self::assertSame('3', $this->session()->get('korpa'), 'sljedeća instanca vidi novi ID');
    }

    public function testRegenerateBezPostojeceSesijePraviNovu(): void
    {
        $session = $this->session();
        $session->regenerate();
        $session->put('kljuc', 'vrijednost');

        self::assertMatchesRegularExpression('/^[a-f0-9]{64}$/', $_COOKIE[self::COOKIE]);
        self::assertSame('vrijednost', $this->session()->get('kljuc'));
    }

    private function session(): MemcachedSession
    {
        return new MemcachedSession($this->memcached, self::COOKIE, $this->prefix, 60, false);
    }
}
