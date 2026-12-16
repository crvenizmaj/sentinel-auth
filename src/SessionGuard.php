<?php

declare(strict_types=1);

namespace CrveniZmaj\SentinelAuth;

use CrveniZmaj\SentinelAuth\Exceptions\AuthenticationException;
use CrveniZmaj\SentinelAuth\Sessions\SessionInterface;
use CrveniZmaj\SentinelAuth\Users\UserInterface;

/**
 * Veza između Sentinel fasade i HTTP sesije.
 *
 * Sentinel ne zna ništa o sesiji ni kolačićima: prijava vraća persistence kod,
 * a provjera ga traži nazad. Ova klasa taj kod čuva u sesiji (i u kolačiću
 * kada je traženo "zapamti me") i vraća trenutno prijavljenog korisnika.
 */
final class SessionGuard
{
    private const SESSION_KEY = 'persistence_code';

    private ?UserInterface $current = null;
    private bool $resolved = false;

    public function __construct(
        private readonly Sentinel $sentinel,
        private readonly SessionInterface $session,
        private readonly string $rememberCookie = 'sentinel_remember',
        private readonly int $rememberDays = 30,
        private readonly bool $secureCookie = true,
    ) {
    }

    /**
     * @param array{login?: string, email?: string, password: string} $credentials
     * @param bool $remember Ako je true, kod se čuva i u kolačiću, pa prijava
     *                       preživljava istek sesije.
     *
     * @throws AuthenticationException Pogrešni podaci, throttling ili neaktiviran nalog.
     */
    public function authenticate(#[\SensitiveParameter] array $credentials, string $ip, bool $remember = false): UserInterface
    {
        $result = $this->sentinel->authenticate($credentials, $ip, $remember);
        $code   = $result['persistence_code'];

        // Novi ID sesije nakon prijave - zaštita od session fixation.
        $this->session->regenerate();
        $this->session->put(self::SESSION_KEY, $code);

        if ($remember) {
            $this->setRememberCookie($code, time() + $this->rememberDays * 86400);
        } else {
            // Stari kolačić (iste ili ranije prijave, možda drugog korisnika)
            // bi nakon isteka sesije ponovo prijavio svog vlasnika.
            $this->forgetRememberCookie();
        }

        $this->current  = $result['user'];
        $this->resolved = true;

        return $this->current;
    }

    /**
     * Trenutno prijavljeni korisnik, ili null. Rezultat se pamti do kraja zahtjeva.
     */
    public function check(): ?UserInterface
    {
        if ($this->resolved) {
            return $this->current;
        }

        $this->resolved = true;

        $code       = $this->session->get(self::SESSION_KEY);
        $fromCookie = false;

        if ($code === null) {
            $cookie     = $_COOKIE[$this->rememberCookie] ?? null;
            $code       = is_string($cookie) ? $cookie : null;
            $fromCookie = $code !== null;
        }

        if ($code === null) {
            return null;
        }

        $user = $this->sentinel->check($code);

        if ($user === null) {
            // Kod je opozvan ili nevažeći - počisti ga da se ne provjerava ponovo.
            $this->forgetCode();

            return null;
        }

        if ($fromCookie) {
            // Prijava iz kolačića je nova prijava u ovoj sesiji, pa i ona
            // dobija novi ID sesije, kao authenticate().
            $this->session->regenerate();
            $this->session->put(self::SESSION_KEY, $code);
        }

        return $this->current = $user;
    }

    public function getUser(): ?UserInterface
    {
        return $this->check();
    }

    /**
     * @param bool $everywhere Ako je true, odjavljuje korisnika sa svih uređaja.
     */
    public function logout(bool $everywhere = false): void
    {
        $user = $this->check();

        if ($user !== null) {
            $this->sentinel->logout($user, $this->session->get(self::SESSION_KEY), $everywhere);
        }

        $this->forgetCode();
        $this->current = null;
    }

    public function getSentinel(): Sentinel
    {
        return $this->sentinel;
    }

    private function forgetCode(): void
    {
        $this->session->forget(self::SESSION_KEY);
        $this->forgetRememberCookie();
    }

    private function forgetRememberCookie(): void
    {
        if (isset($_COOKIE[$this->rememberCookie])) {
            $this->setRememberCookie('', time() - 3600);
            unset($_COOKIE[$this->rememberCookie]);
        }
    }

    private function setRememberCookie(string $value, int $expires): void
    {
        if (headers_sent()) {
            return;
        }

        setcookie($this->rememberCookie, $value, [
            'expires'  => $expires,
            'path'     => '/',
            'secure'   => $this->secureCookie,
            'httponly' => true,
            'samesite' => 'Lax',
        ]);
    }
}
