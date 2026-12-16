<?php

declare(strict_types=1);

namespace CrveniZmaj\SentinelAuth;

/**
 * Nazivi tabela dolaze iz konfiguracije (SentinelBootstrapper), ne direktno
 * od korisnika - ali pošto se ubacuju u SQL string interpolacijom (PDO ne
 * podržava bind za identifikatore - tabele/kolone), vrijedi ih validirati
 * na ulazu. Ovo štiti od slučajne greške u konfiguraciji (npr. config
 * vrijednost koja je negdje slučajno povezana sa user inputom), ne samo
 * od namjernog napada.
 *
 * Dozvoljen format: slova, brojevi, underscore, mora počinjati slovom ili
 * underscore-om (standardni SQL identifikator, bez razmaka/navodnika/tačaka).
 */
trait ValidatesIdentifier
{
    private function validateIdentifier(string $name, string $context): string
    {
        if (preg_match('/\A[A-Za-z_][A-Za-z0-9_]*\z/', $name) !== 1) {
            throw new \InvalidArgumentException(
                "Nevažeći SQL identifikator za {$context}: '{$name}'. " .
                'Dozvoljena su samo slova, brojevi i underscore, mora počinjati slovom/underscore-om.'
            );
        }

        return $name;
    }
}
