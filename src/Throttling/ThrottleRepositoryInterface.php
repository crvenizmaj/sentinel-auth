<?php

declare(strict_types=1);

namespace CrveniZmaj\SentinelAuth\Throttling;

/**
 * Provjera se radi PRIJE pokušaja login-a (da li je IP/user/global trenutno
 * blokiran), a log() se zove POSLIJE pokušaja (uspješnog ili neuspješnog)
 * da ažurira evidenciju.
 *
 * Implementacije provjeravaju tri nivoa - "global" (cijela instanca, štiti
 * od distribuiranih napada), "ip" i "user" - svaki sa svojim pragovima.
 */
interface ThrottleRepositoryInterface
{
    /**
     * @param int|null $userId null ako korisnik još nije identifikovan (npr. nepostojeći email)
     */
    public function check(?int $userId, string $ip): ThrottleStatus;

    /**
     * @param int|null $userId null ako korisnik nije pronađen (npr. pokušaj sa nepostojećim emailom -
     *                          ovo se SVEJEDNO loguje po IP-u, da se onemoguci enumeration kroz throttling)
     */
    public function log(?int $userId, string $ip, bool $successful): void;
}
