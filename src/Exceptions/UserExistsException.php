<?php

declare(strict_types=1);

namespace CrveniZmaj\SentinelAuth\Exceptions;

/**
 * Email je već zauzet. Nasljeđuje \InvalidArgumentException, kao i ostale
 * greške u podacima iz create()/update(), pa ga pozivalac koji već hvata
 * neispravne podatke obrađuje bez izmjena.
 */
final class UserExistsException extends \InvalidArgumentException
{
    public function __construct()
    {
        parent::__construct('Korisnik sa tim emailom već postoji.');
    }
}
