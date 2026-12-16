<?php

declare(strict_types=1);

namespace CrveniZmaj\SentinelAuth;

/**
 * Persistence, aktivacioni i reset kodovi se generišu sa
 * bin2hex(random_bytes(32)) -> tačno 64 hex karaktera. Provjera formata na
 * ulazu (prije slanja u SQL) sprečava da neočekivan/predugačak/malformiran
 * string ikad stigne do upita - ovo nije zaštita od SQL injection-a
 * (parametri su već bind-ovani), već "fail fast" provjera ulaznih podataka.
 */
trait ValidatesCode
{
    private function isValidCode(string $code): bool
    {
        return preg_match('/\A[a-f0-9]{64}\z/', $code) === 1;
    }
}
