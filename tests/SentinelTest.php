<?php

declare(strict_types=1);

namespace CrveniZmaj\SentinelAuth\Tests;

use CrveniZmaj\SentinelAuth\Exceptions\AuthenticationException;
use CrveniZmaj\SentinelAuth\Exceptions\NotActivatedException;
use CrveniZmaj\SentinelAuth\Exceptions\ThrottlingException;
use CrveniZmaj\SentinelAuth\Exceptions\UserExistsException;
use CrveniZmaj\SentinelAuth\Sentinel;

final class SentinelTest extends DatabaseTestCase
{
    private const EMAIL = 'pero@example.com';

    public function testPrijavaUvijekIzdajePersistenceKod(): void
    {
        $sentinel = $this->sentinel();
        $user     = $this->createUser($sentinel, self::EMAIL);

        $result = $sentinel->authenticate($this->credentials(), self::IP, false);

        self::assertSame($user->getUserId(), $result['user']->getUserId());
        self::assertMatchesRegularExpression('/^[a-f0-9]{64}$/', $result['persistence_code']);
        self::assertSame(1, $this->countRows('persistences'));
        self::assertSame($user->getUserId(), $sentinel->check($result['persistence_code'])?->getUserId());

        $sentinel->logout($result['user'], $result['persistence_code']);

        self::assertNull($sentinel->check($result['persistence_code']));
    }

    public function testPogresnaLozinkaINepostojeciEmailDajuIstuPoruku(): void
    {
        $sentinel = $this->sentinel();
        $this->createUser($sentinel, self::EMAIL);

        $wrongPassword = $this->attempt($sentinel, self::EMAIL, 'pogresna');
        $unknownEmail  = $this->attempt($sentinel, 'niko@example.com', 'pogresna');

        self::assertSame(AuthenticationException::class, $wrongPassword::class);
        self::assertSame(AuthenticationException::class, $unknownEmail::class);
        self::assertSame($wrongPassword->getMessage(), $unknownEmail->getMessage());
        self::assertSame(1, $this->countRows('throttle', 'user_id IS NOT NULL'));
        self::assertSame(1, $this->countRows('throttle', 'user_id IS NULL'));
    }

    public function testNepostojeciEmailTrosiIstiHashKaoPogresnaLozinka(): void
    {
        $hasher   = new CountingHasher();
        $sentinel = $this->sentinel(['hasher' => $hasher]);
        $this->createUser($sentinel, self::EMAIL);

        $hasher->calls = 0;
        $this->attempt($sentinel, self::EMAIL, 'pogresna');
        self::assertSame(1, $hasher->calls, 'pogrešna lozinka: jedna provjera hasha');

        // Ranije je nepostojeći email odbijen bez ikakvog hashiranja, pa je
        // odgovor bio primjetno brži.
        $hasher->calls = 0;
        $this->attempt($sentinel, 'niko@example.com', 'pogresna');
        self::assertSame(1, $hasher->calls, 'nepostojeći email: jedno hashiranje');
    }

    public function testZauzetEmailDajeUserExistsException(): void
    {
        $sentinel = $this->sentinel();
        $this->createUser($sentinel, self::EMAIL);
        $other = $this->createUser($sentinel, 'mara@example.com');

        try {
            $this->createUser($sentinel, self::EMAIL);
            self::fail('registracija sa zauzetim emailom mora biti odbijena');
        } catch (UserExistsException $e) {
            self::assertInstanceOf(\InvalidArgumentException::class, $e);
        }

        $this->expectException(UserExistsException::class);
        $sentinel->getUserRepository()->update($other, ['email' => self::EMAIL]);
    }

    public function testPrijavaUpisujeLastLoginSatomBaze(): void
    {
        $sentinel = $this->sentinel();
        $this->createUser($sentinel, self::EMAIL);

        $sentinel->authenticate($this->credentials(), self::IP);

        $drift = (int) $this->pdo->query(
            'SELECT ABS(TIMESTAMPDIFF(SECOND, last_login, NOW())) FROM ' . self::TABLES['users']
        )->fetchColumn();

        self::assertLessThan(5, $drift);
    }

    public function testBlokiranKorisnikDobijaBlokaduIPrijeProvjereLozinke(): void
    {
        $sentinel = $this->sentinel();
        $this->createUser($sentinel, self::EMAIL);

        for ($i = 0; $i < 5; $i++) {
            self::assertSame(AuthenticationException::class, $this->attempt($sentinel, self::EMAIL, 'pogresna')::class);
        }

        // I pogrešna i ispravna lozinka sada daju blokadu, a pokušaji se ne upisuju.
        self::assertInstanceOf(ThrottlingException::class, $this->attempt($sentinel, self::EMAIL, 'pogresna'));
        $blocked = $this->attempt($sentinel, self::EMAIL, self::PASSWORD);
        self::assertInstanceOf(ThrottlingException::class, $blocked);
        self::assertLessThanOrEqual(60, $blocked->retryAfterSeconds);
        self::assertSame(5, $this->countRows('throttle'));
    }

    public function testBlokadaJednogKorisnikaNeSmetaDrugomSaIsteAdrese(): void
    {
        $sentinel = $this->sentinel();
        $this->createUser($sentinel, self::EMAIL);
        $other = $this->createUser($sentinel, 'mara@example.com');

        for ($i = 0; $i < 5; $i++) {
            $this->attempt($sentinel, self::EMAIL, 'pogresna');
        }

        $result = $sentinel->authenticate(['email' => 'mara@example.com', 'password' => self::PASSWORD], self::IP);

        self::assertSame($other->getUserId(), $result['user']->getUserId());
    }

    public function testNakonCekanjaUspjesnaPrijavaBrisePromasaje(): void
    {
        $sentinel = $this->sentinel();
        $user     = $this->createUser($sentinel, self::EMAIL);

        for ($i = 0; $i < 5; $i++) {
            $this->attempt($sentinel, self::EMAIL, 'pogresna');
        }

        $this->ageAttempts(61);

        $result = $sentinel->authenticate($this->credentials(), self::IP);

        self::assertSame($user->getUserId(), $result['user']->getUserId());
        self::assertSame(0, $this->countRows('throttle'));
    }

    public function testNeaktiviranNalogSeOdbija(): void
    {
        $sentinel = $this->sentinel();
        $sentinel->register(['email' => self::EMAIL, 'password' => self::PASSWORD]);

        self::assertInstanceOf(NotActivatedException::class, $this->attempt($sentinel, self::EMAIL, self::PASSWORD));
    }

    public function testRoleAllISyncRoles(): void
    {
        $sentinel = $this->sentinel();
        $user     = $this->createUser($sentinel, self::EMAIL);
        $roles    = $sentinel->getRoleRepository();

        $admin  = $roles->create(['slug' => 'admin', 'name' => 'Administrator', 'permissions' => ['articles.*' => true]]);
        $editor = $roles->create(['slug' => 'urednik', 'name' => 'Urednik']);
        $guest  = $roles->create(['slug' => 'gost', 'name' => 'Gost']);

        self::assertSame(['admin', 'urednik', 'gost'], $this->slugs($roles->all()));

        $roles->syncRoles($user->getUserId(), [$admin->getRoleId(), $editor->getRoleId()]);
        self::assertSame(['admin', 'urednik'], $this->slugs($roles->getRolesForUser($user->getUserId())));
        self::assertTrue($sentinel->inRole($user, 'admin'));
        self::assertTrue($sentinel->can($user, 'articles.edit'));

        // Nepostojeća rola (9999) se preskače, a role van liste se uklanjaju.
        $roles->syncRoles($user->getUserId(), [$editor->getRoleId(), $guest->getRoleId(), 9999]);
        self::assertSame(['urednik', 'gost'], $this->slugs($roles->getRolesForUser($user->getUserId())));
        self::assertFalse($sentinel->can($user, 'articles.edit'));

        $roles->syncRoles($user->getUserId(), []);
        self::assertSame([], $roles->getRolesForUser($user->getUserId()));
    }

    public function testRoleSeCitajuJednomPoZahtjevu(): void
    {
        $sentinel = $this->sentinel();
        $user     = $this->createUser($sentinel, self::EMAIL);
        $roles    = $sentinel->getRoleRepository();

        $editor = $roles->create(['slug' => 'urednik', 'name' => 'Urednik', 'permissions' => ['articles.*' => true]]);
        $roles->assignRole($user->getUserId(), $editor->getRoleId());
        self::assertTrue($sentinel->can($user, 'articles.edit'));

        // Izmjena mimo repozitorija (drugi proces) se ne vidi do novog zahtjeva.
        $this->pdo->exec('DELETE FROM ' . self::TABLES['role_users']);
        self::assertTrue($sentinel->inRole($user, 'urednik'), 'role su iz keša');
        self::assertFalse($this->sentinel()->inRole($user, 'urednik'), 'nova instanca čita bazu');

        // Izmjena kroz repozitorij prazni keš.
        $roles->assignRole($user->getUserId(), $editor->getRoleId());
        $roles->update($editor, ['permissions' => ['articles.*' => false]]);
        self::assertFalse($sentinel->can($user, 'articles.edit'));
    }

    public function testKorisnikIzlazeKoloneAliNeLozinku(): void
    {
        $sentinel = $this->sentinel();
        $created  = $this->createUser($sentinel, self::EMAIL);

        $user = $sentinel->getUserRepository()->findById($created->getUserId());

        self::assertNotNull($user);
        self::assertSame('Pero', $user->first_name);
        self::assertSame('Pero', $user->get('first_name'));
        self::assertTrue(isset($user->first_name));
        self::assertNull($user->password);
        self::assertFalse(isset($user->password));
        self::assertNotSame('', $user->getUserPassword());
    }

    /**
     * @return array{email: string, password: string}
     */
    /**
     * Greška baze ili hashera tokom prijave ne smije ostaviti lozinku u
     * stack traceu (logovi, stranice sa greškom).
     */
    public function testLozinkaNeUlaziUStackTrace(): void
    {
        $previous = ini_set('zend.exception_ignore_args', '0');

        // Vlastiti hasher sam označava svoje parametre; test gleda okvire biblioteke.
        $hasher = new class implements \CrveniZmaj\SentinelAuth\Hashing\HasherInterface {
            public function hash(#[\SensitiveParameter] string $value): string
            {
                throw new \RuntimeException('hash');
            }

            public function check(#[\SensitiveParameter] string $value, string $hashedValue): bool
            {
                throw new \RuntimeException('check');
            }

            public function needsRehash(string $hashedValue): bool
            {
                return false;
            }
        };

        $this->createUser($this->sentinel(), self::EMAIL);
        $sentinel = $this->sentinel(['hasher' => $hasher]);

        try {
            // Nepostojeći korisnik (lažni hash) i postojeći (provjera lozinke).
            foreach (['niko@example.com', self::EMAIL] as $email) {
                try {
                    $sentinel->authenticate(['email' => $email, 'password' => 'tajna-lozinka-123'], self::IP);
                    self::fail('hasher je morao baciti izuzetak');
                } catch (\RuntimeException $e) {
                    self::assertStringNotContainsString('tajna-lozinka-123', $e->getTraceAsString());
                    self::assertStringNotContainsString('tajna-lozinka-123', print_r($e->getTrace(), true));
                }
            }
        } finally {
            ini_set('zend.exception_ignore_args', (string) $previous);
        }
    }

    public function testDumpKorisnikaNeSadrziHashLozinke(): void
    {
        $user = $this->createUser($this->sentinel(), self::EMAIL);
        $hash = $user->getUserPassword();

        ob_start();
        var_dump($user);
        $dump = (string) ob_get_clean();

        self::assertStringNotContainsString($hash, $dump);
        self::assertStringNotContainsString($hash, print_r($user, true));
        self::assertStringContainsString(self::EMAIL, $dump);
    }

    private function credentials(): array
    {
        return ['email' => self::EMAIL, 'password' => self::PASSWORD];
    }

    private function attempt(Sentinel $sentinel, string $email, string $password): AuthenticationException
    {
        try {
            $sentinel->authenticate(['email' => $email, 'password' => $password], self::IP);
        } catch (AuthenticationException $e) {
            return $e;
        }

        self::fail('Očekivan je AuthenticationException.');
    }

    /**
     * @param list<\CrveniZmaj\SentinelAuth\Roles\RoleInterface> $roles
     *
     * @return list<string>
     */
    private function slugs(array $roles): array
    {
        $slugs = array_map(static fn ($role): string => $role->getRoleSlug(), $roles);

        return array_values($slugs);
    }
}
