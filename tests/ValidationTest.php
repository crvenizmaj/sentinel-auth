<?php

declare(strict_types=1);

namespace CrveniZmaj\SentinelAuth\Tests;

use CrveniZmaj\SentinelAuth\Persistences\PdoPersistenceRepository;
use PHPUnit\Framework\TestCase;

/** Provjere ulaza koje ne traže bazu (konstruktori ne šalju upite). */
final class ValidationTest extends TestCase
{
    private \PDO $pdo;

    protected function setUp(): void
    {
        if (! in_array('sqlite', \PDO::getAvailableDrivers(), true)) {
            self::markTestSkipped('PDO sqlite driver nije dostupan.');
        }

        $this->pdo = new \PDO('sqlite::memory:');
    }

    public function testNazivTabeleSaZavrsnimPrelomomLinijeSeOdbija(): void
    {
        $this->expectException(\InvalidArgumentException::class);

        new PdoPersistenceRepository($this->pdo, ['table' => "persistences\n"]);
    }

    public function testIspravanNazivTabeleSePrihvata(): void
    {
        new PdoPersistenceRepository($this->pdo, ['table' => 'sa_test_persistences']);

        $this->addToAssertionCount(1);
    }
}
