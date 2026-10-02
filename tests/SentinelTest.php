<?php

declare(strict_types=1);

namespace CrveniZmaj\SentinelAuth\Tests;

use CrveniZmaj\SentinelAuth\Exceptions\AuthenticationException;
use CrveniZmaj\SentinelAuth\Exceptions\NotActivatedException;
use CrveniZmaj\SentinelAuth\Exceptions\ThrottlingException;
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
