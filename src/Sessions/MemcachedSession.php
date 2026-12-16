<?php

declare(strict_types=1);

namespace CrveniZmaj\SentinelAuth\Sessions;

/**
 * Session implementacija koja čuva podatke direktno u Memcached-u, bez
 * korištenja PHP $_SESSION / session_set_save_handler.
 *
 * Identitet sesije se prati preko jednog kolačića koji sadrži samo
 * nasumični session ID (ne i podatke) - sami podaci sjede u Memcached-u
 * pod ključem "{$prefix}{$sessionId}".
 *
 * Sigurnosne napomene:
 * - Session ID se generiše sa random_bytes() (kriptografski siguran), 32 bajta -> 64 hex karaktera.
 * - Kolačić se postavlja sa httponly + secure + samesite=Lax po defaultu.
 * - TTL u Memcached-u i rok kolačića se produžavaju jednom po zahtjevu, pri prvom
 *   čitanju postojeće sesije (sliding expiration), kao kod standardnih PHP sesija.
 * - ID iz kolačića za koji u Memcached-u nema podataka se ne koristi; prvi upis
 *   pravi novu sesiju sa novim ID-jem (strict mode).
 * - regenerate() prebacuje podatke pod novi ID i briše stari ključ.
 */
final class MemcachedSession implements SessionInterface
{
    private ?string $sessionId = null;

    /** @var array<string,string>|null Lokalni cache učitanih podataka za ovaj request */
    private ?array $data = null;

    public function __construct(
        private readonly \Memcached $memcached,
        private readonly string $cookieName = 'sentinel_session',
        private readonly string $keyPrefix = 'sentinel_session:',
        private readonly int $ttlSeconds = 7200,
        private readonly bool $secureCookie = true,
    ) {
    }

    public function get(string $key): ?string
    {
        $data = $this->loadData();

        return $data[$key] ?? null;
    }

    public function put(string $key, string $value): void
    {
        $data = $this->loadData();

        $data[$key] = $value;

        $this->saveData($data);
    }

    public function forget(string $key): void
    {
        $data = $this->loadData();

        unset($data[$key]);

        $this->saveData($data);
    }

    public function regenerate(): void
    {
        $data  = $this->loadData();
        $oldId = $this->resolveSessionId(createIfMissing: false);

        if ($oldId !== null) {
            $this->memcached->delete($this->keyPrefix . $oldId);
        }

        $this->startNewSession();
        $this->saveData($data);
    }

    /**
     * @return array<string,string>
     */
    private function loadData(): array
    {
        if ($this->data !== null) {
            return $this->data;
        }

        $id = $this->resolveSessionId(createIfMissing: false);

        if ($id === null) {
            return $this->data = [];
        }

        $stored = $this->memcached->get($this->keyPrefix . $id);

        if (! is_array($stored)) {
            // Ključ ne postoji (istekao, ili ID nije izdao server nego ga je neko
            // podmetnuo) - ID se odbacuje, pa prvi upis pravi novu sesiju sa novim
            // ID-jem (kao session.use_strict_mode kod PHP sesija).
            $this->sessionId = null;
            unset($_COOKIE[$this->cookieName]);

            return $this->data = [];
        }

        // Touch da produžimo TTL (sliding expiration), tiho - ne blokira na grešci.
        // Kolačić se produžava zajedno sa podacima, inače bi istekao ttlSeconds
        // nakon nastanka sesije bez obzira na aktivnost.
        $this->memcached->touch($this->keyPrefix . $id, $this->ttlSeconds);
        $this->setSessionCookie($id);

        /** @var array<string,string> $stored */
        return $this->data = $stored;
    }

    /**
     * @param array<string,string> $data
     */
    private function saveData(array $data): void
    {
        $this->data = $data;

        $id = $this->resolveSessionId(createIfMissing: true);

        $this->memcached->set($this->keyPrefix . $id, $data, $this->ttlSeconds);
    }

    private function resolveSessionId(bool $createIfMissing): ?string
    {
        if ($this->sessionId !== null) {
            return $this->sessionId;
        }

        $existing = $_COOKIE[$this->cookieName] ?? null;

        if (is_string($existing) && preg_match('/\A[a-f0-9]{64}\z/', $existing) === 1) {
            return $this->sessionId = $existing;
        }

        if (! $createIfMissing) {
            return null;
        }

        return $this->startNewSession();
    }

    private function startNewSession(): string
    {
        $id = bin2hex(random_bytes(32));

        $this->setSessionCookie($id);

        // Ostatak zahtjeva (i nova instanca ove klase) vidi novi ID.
        $_COOKIE[$this->cookieName] = $id;

        return $this->sessionId = $id;
    }

    private function setSessionCookie(string $id): void
    {
        if (headers_sent()) {
            // Ne možemo postaviti header - sesija će biti samo "per request"
            // (ovo se ne smije tiho ignorisati u produkciji; logovati upozorenje
            // na app nivou ako se ovo desi).
            return;
        }

        setcookie($this->cookieName, $id, [
            'expires'  => time() + $this->ttlSeconds,
            'path'     => '/',
            'secure'   => $this->secureCookie,
            'httponly' => true,
            'samesite' => 'Lax',
        ]);
    }
}
